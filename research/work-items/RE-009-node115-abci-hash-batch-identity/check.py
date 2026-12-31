"""Recompile the selected #115 boundaries and audit all external operands."""
from collections import Counter
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / "RE-009-node115-abci-checkpoint-execution"
sys.path.insert(0, str(PREVIOUS))
from verify import ROOT, Target, compare, mutations, operands, require, sha
from elf_index import sections

# A named symbol and all its instances, including the helpers reached from
# more than one caller. These are complete STT_FUNC sections, never prefixes.
PROBES = {
    "hash": [
        ("root_bridge", "10hash_probe11root_bridge17h", [0x2bb37c0, 0x548d8c0, 0x548dad0]),
        ("drop_node", "drop_in_place$LT$node115_abci..abci_hash..ReductionNode$GT$", [0x2c9f3b0, 0x563a8e0]),
        ("drop_row", "drop_in_place$LT$node115_abci..abci_hash..ReductionRow$GT$", [0x2312020, 0x5b26420]),
    ],
    "live": [
        ("advance", "10live_probe7advance17h", [0x229b760]),
        ("drop_input", "drop_in_place$LT$alloc..vec..Vec$LT$core..option..Option$LT$live_probe..Status",
         [0x22fc7f0, 0x5623030, 0x5b0c670]),
        ("drop_output", "drop_in_place$LT$alloc..vec..Vec$LT$live_probe..Output", [0x2305400, 0x5b16ef0]),
    ],
    "core": [
        ("assert_lengths", "13assert_failedjjEB4_", [0x167bbb6]),
        ("debug_reference", "fmtRjNtB6_5Debug3fmtB8_", [0x16873c0]),
        ("debug_usize", "fmt3numjNtB7_5Debug3fmt", [0x1688ef0]),
        ("display_str", "fmtReNtB6_7Display3fmtB8_", [0x24a7c50, 0x5616320]),
    ],
}


def build(out, project):
    cmd = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
           "--manifest-path", str((HERE / project / "Cargo.toml").relative_to(ROOT)),
           "--target-dir", str(out)]
    if project == "live":
        cmd.extend(["--", "-Cllvm-args=-import-instr-limit=250"])
    print("RUSTFLAGS='-C save-temps'", *cmd, flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True, env={**os.environ, "CARGO_BUILD_JOBS": "3",
                                                  "RUSTFLAGS": "-C save-temps"})


def functions(data, needles):
    """Resolve ELF64 little-endian section, symbol, RELA, and local constant references."""
    require(data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", data, 16) == (1, 62), "ET_REL")
    secs = sections(data)
    headers = struct.unpack_from("<Q", data, 40)[0]
    stride = struct.unpack_from("<H", data, 58)[0]

    def contents(index):
        section = secs[index]
        return data[section["offset"]:section["offset"] + section["size"]]

    def links(index):
        return struct.unpack_from("<II", data, headers + stride * index + 40)

    for tab, table in enumerate(secs):
        if table["type"] != 2:
            continue
        strings = contents(links(tab)[0])
        symbols = list(struct.iter_unpack("<IBBHQQ", contents(tab)))

        def name(row):
            at = row[0]
            return strings[at:strings.index(0, at)].decode() if at else secs[row[3]]["name"]

        for symbol in symbols:
            _, info, _, index, start, length = symbol
            if info & 15 != 2 or not index:
                continue
            key = name(symbol)
            if not any(part in key for part in needles):
                continue
            body = contents(index)
            require(secs[index]["name"] in (".text." + key, ".text.unlikely." + key) and start == 0 and length == len(body), key)
            fields = []
            for ri, rs in enumerate(secs):
                if rs["type"] != 4 or links(ri) != (tab, index):
                    continue
                for off, r_info, addend in struct.iter_unpack("<QQq", contents(ri)):
                    kind = r_info & 0xffffffff
                    require(kind in (2, 4, 9) and addend == -4 and off+4 <= length, key)
                    ref = symbols[r_info >> 32]
                    dest = name(ref).removeprefix(".text.")
                    constant = None
                    if dest.startswith(".LCPI"):
                        require(secs[ref[3]]["name"].startswith(".rodata"), dest)
                        constant = contents(ref[3])[ref[4]:ref[4]+16]
                    fields.append((dict(offset=off, kind=kind, width=4, addend=addend), dest, constant))
            yield key, body, fields


def select(out, project):
    crate = project + "_probe"
    needles = [s for _, s, _ in PROBES[project]]
    found = []
    glob = "live_probe-*.core-*.core.*.rcgu.o" if project == "core" else f"{crate}-*.{crate}.*.rcgu.o"
    for path in sorted((out / "release/deps").glob(glob)):
        found.extend(functions(path.read_bytes(), needles))
    references = set()
    for role, token, sites in PROBES[project]:
        candidates = [(k, b, f) for k, b, f in found if token in k]
        # ThinLTO may leave more than one copy of generic drop glue.
        # Follow the relocation in the selected caller to disambiguate.
        if len(candidates) > 1:
            candidates = [(k,b,f) for k,b,f in candidates if k in references]
        (key, body, fields), = candidates
        references.update(dest for _,dest,_ in fields)
        yield role, sites, key, body, fields


def evidence(target, out, compile_probes, projects):
    compiled = bytearray()
    records = []
    totals = Counter()
    for project in projects:
        if compile_probes and project != "core":
            build(out, project)
        for role, sites, key, body, fields in select(out, project):
            src_offset = len(compiled)
            compiled.extend(body)
            relocs = [r for r,_,_ in fields]
            for site in sites:
                native = target.body(site)
                end = site + len(native)
                diff = compare(body, native, relocs)
                print(hex(site), role, len(body), diff["raw_equal_bytes"], "raw equal,",
                      len(fields), "fields, other differences", diff["non_relocation_difference_offsets"])
                require(diff["relocation_qualified"] and not diff["raw_equal"], role)
                decoded = operands(target.disassemble(site, native), site, end)
                # A recursive direct call to the function's own entry is a
                # relocation in these objects but an internal branch in the ELF.
                for insn in target.disassemble(site, native):
                    if insn.mnemonic == "call" and insn.op_str == hex(site):
                        decoded[insn.address + insn.imm_offset - site] = insn, site
                require(set(decoded) == {r["offset"] for r in relocs}, hex(site))
                # The negative control changes an external field, never an internal branch.
                mutations(target, site, body, native, sorted(relocs, key=lambda r: decoded[r["offset"]][1] == site))
                links = []
                for r, source_name, constant in fields:
                    off = r["offset"]
                    insn, dest = decoded[off]
                    resolved = target.relative.get(dest, dest)
                    link = dict(field=off, source_symbol=source_name, instruction=hex(insn.address),
                                mnemonic=insn.mnemonic, effective_va=hex(dest), resolved_va=hex(resolved))
                    if constant is not None:
                        size = insn.operands[-1].size
                        require(size in (8,16) and target.read(dest,size) == constant[:size], source_name)
                        link["equal_constant"] = constant[:size].hex()
                    elif resolved in target.fdes:
                        link["destination_fde_sha256"] = sha(target.body(resolved))
                    links.append(link)
                records.append(dict(start=site, end=end, target_body_sha256=sha(native),
                                    source_offset=src_offset, source_length=len(body), source_body_sha256=sha(body),
                                    project=project, role=role, symbol=key, relocations=relocs, links=links,
                                    comparison=diff))
                totals.update({k:diff[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes",
                                                    "raw_equal", "relocation_qualified")})
    print("aggregate", dict(totals))
    return bytes(compiled), dict(target_sha256=sha(target.data), records=records)


def debug_table(target, out, records):
    # Follow the ET_REL pointer from assert_failed to the local 32-byte
    # vtable, then follow the x86-64 absolute relocation to the Debug shim.
    assertion, shim, number = records[:3]
    table, inner = assertion["links"]
    obj, = (out / "release/deps").glob("live_probe-*.core-*.core.*.rcgu.o")
    data = obj.read_bytes()
    secs = sections(data)
    section_name = table["source_symbol"]
    sec, = [s for s in secs if s["name"] == section_name]
    raw = data[sec["offset"]:sec["offset"] + sec["size"]]
    rela, = [s for s in secs if s["name"] == ".rela" + section_name]
    headers = struct.unpack_from("<Q", data, 40)[0]
    stride = struct.unpack_from("<H", data, 58)[0]
    link, idx = struct.unpack_from("<II", data, headers + stride * secs.index(rela) + 40)
    require(rela["size"] == 24 and secs[idx] == sec and secs[link]["type"] == 2, "vtable RELA")
    off, info, addend = struct.unpack_from("<QQq", data, rela["offset"])
    _, typ, _, code, base, _ = struct.unpack_from("<IBBHQQ", data, secs[link]["offset"] + 24 * (info >> 32))
    require((off, info & 0xffffffff, addend, base) == (24, 1, 0, 0) and typ & 15 == 3
            and secs[code]["name"] == ".text." + shim["symbol"], "wrong Debug method")
    dest = int(table["effective_va"], 16)
    require(raw == target.read(dest, 32) == struct.pack("<QQQQ", 0,8,8,0), "vtable bytes")
    require([target.relative.get(dest+i) for i in (0,8,16,24)] == [None,None,None,shim["start"]]
            and shim["links"][0]["source_symbol"] == number["symbol"]
            and shim["links"][0]["resolved_va"] == hex(number["start"])
            and inner["resolved_va"] == "0x1680d35", "Debug link")
    return dict(va=hex(dest), bytes=raw.hex(), relocation_offset=off,
                source_kind="R_X86_64_64", target_kind="R_X86_64_RELATIVE",
                debug_method=hex(shim["start"]))


def save(bodies, result, prefix, write):
    for path, data in [(HERE / (prefix + "bodies.bin"), bodies),
                       (HERE / (prefix + "compiled.json"), (json.dumps(result,indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(data == path.read_bytes(), path.name + " drift")
        print(path.name, sha(data))


def check(out, write=False, compile_probes=True):
    target = Target()
    b, result = evidence(target, out, compile_probes, ("hash", "live"))
    save(b, result, "", write)
    b, core = evidence(target, out, False, ("core",))
    core["debug_table"] = debug_table(target, out, core["records"])
    for row in core["records"][3:]:
        link, = row["links"]
        require(link["source_symbol"].endswith("9Formatter3pad") and
                link["resolved_va"] == "0x167fa70", "wrong string formatter")
    print("Debug table", core["debug_table"])
    save(b, core, "core-", write)


if __name__ == "__main__":
    base = ROOT / "work/abci-close"
    base.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        check(Path(tmp), write=sys.argv[1:] == ["--write"])
