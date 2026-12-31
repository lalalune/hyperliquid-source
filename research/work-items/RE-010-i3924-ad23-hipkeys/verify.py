#!/usr/bin/env python3
"""RE-010 #3924. Verify all three node #115 HIP-3 selector bodies, tables and unwind records."""
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE), str(ROOT / "tools")]
import byte_progress as bp
import unwind_compare_115 as unwind
from vectors import ROUTES, SLOTS, differential
import x86_115

check = unwind.require
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
HARNESS = HERE.parent / "RE-010-node115-dispatch-low-vault-scope"
LOCK = "97387f25bcfde59bd64f807932b7c3356b11cfc34880b90f5fc36157aa7f38fe"
PATH = "l1/src/dex_registry/clearinghouses.rs"
SOURCES = ("hip.rs", PATH, "fixtures.rs")
CARGO = ["cargo", "+1.95.0", "build", "--quiet", "--locked", "--offline", "--release", "-j1", "--bin", "scope"]
RUST = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021", "-O", "-Coverflow-checks=yes"]
SHARD = ROOT / "research/byte-windows/action-dispatch-ad23-hipkeys.json"
HELPER = 0x434fae0
DEBUG = 0x46ef6d0
UNWRAP = 0x7d3212
VTABLE = 0x648c5f8
LOCATION = 0x648b990
FILENAME = 0x434c18
PLT = 0x63f0a50
ROW_DROP = 0x44e0810
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def encode(value):
    return (json.dumps(value, default=bytes.hex, indent=2, sort_keys=True) + "\n").encode()


def plain(value):
    return json.loads(encode(value))


def read_target():
    manifest = json.loads((ROOT / "provenance/artifacts.json").read_bytes())
    item, = [i for i in manifest["files"] if i["path"] == unwind.TARGET]
    check(item["sha256"] == SHA == unwind.SHA256 == x86_115.SHA256, "wrong release")
    image = unwind.load_target()  # Checks SHA before parsing the ELF.
    check(len(image.data) == item["size"] and sha(image.data) == SHA, "wrong artifact")
    return image


def section(image, name, va, n):
    s = image.secs[name]
    offset = va - s["address"]
    check(0 <= offset < offset+n <= s["size"], f"outside {name}")
    return image.data[s["offset"]+offset:s["offset"]+offset+n]


def anchors(image):
    """Check slots used by selectors and vtable against the dynamic RELATIVE records."""
    expected = {**SLOTS, VTABLE: ROW_DROP, VTABLE+24: DEBUG, LOCATION: FILENAME}
    sec = image.secs[".rela.dyn"]
    entries = {}
    for offset, info, addend in struct.iter_unpack("<QQq", image.data[sec["offset"]:sec["offset"]+sec["size"]]):
        if offset in expected:
            check(offset not in entries and info == 8, "RELATIVE relocation")
            entries[offset] = addend
    check(entries == expected, "wrong GOT or vtable referent")
    for dest in (*SLOTS.values(), ROW_DROP, DEBUG):
        check(image.frame(dest)["range"] > 0, "slot destination FDE")
    # PLT branch through the imported _Unwind_Resume JUMP_SLOT.
    stub = section(image, ".plt", PLT, 16)
    check(stub[:2] == b"\xff\x25", "PLT opcode")
    slot = PLT+6+struct.unpack_from("<i", stub, 2)[0]
    elf = ELFFile(io.BytesIO(image.data))
    rel = elf.get_section_by_name(".rela.plt")
    row, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
    name = elf.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"]).name
    check((slot, row["r_info_type"], row["r_addend"], name) ==
          (0x64ee178, 7, 0, "_Unwind_Resume"), "PLT resolution")
    check(image.frame(HELPER)["range"] == 0x149, "pair helper FDE")
    helper = image.body(HELPER, 0x149)
    return dict(relative={hex(k): hex(v) for k, v in sorted(entries.items())},
                plt=dict(start=PLT, stub=stub.hex(), slot=slot, symbol=name),
                pair_helper=dict(start=HELPER, end=HELPER+len(helper), sha256=sha(helper)))


def xrefs(image, route):
    rows = []
    for start, va in route.callers:
        length = image.frame(start)["range"]
        caller = image.body(start, length)
        check(start <= va < va+5 <= start+length, "caller extent")
        code = caller[va-start:va-start+5]
        check(code[0] == 0xe8 and va+5+struct.unpack_from("<i", code, 1)[0] == route.start,
              "caller target")
        check(va in {i.address for i in MD.disasm(caller, start)}, "caller instruction boundary")
        rows.append(dict(start=start, end=start+length, sha256=sha(caller), call=va, instruction=code.hex()))
    return rows


def fields(elf, section_name):
    rel = elf.get_section_by_name(".rela"+section_name)
    if rel is None:
        return []
    check(elf.get_section(rel["sh_info"]).name == section_name, "relocation owner")
    syms = elf.get_section(rel["sh_link"])
    rows = []
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        check(sym["st_value"] == 0, "nonzero symbol offset")
        k = r["r_info_type"]
        rows.append(dict(offset=r["r_offset"], width=8 if k == 1 else 4, kind=k,
                         addend=r["r_addend"], symbol=name))
    return rows


def projection(obj, elf, sc, off, length):
    text = elf.get_section(sc)
    check(text.name == ".text.select" and off == 0 and length == text.data_size, "full STT_FUNC")
    body = text.data()
    reloc = fields(elf, text.name)
    check(len(reloc) == 36, "selector field count")
    data = {}
    for role, i in [("table", 0), ("message", 15), ("vtable", 16), ("location", 17)]:
        key = reloc[i]["symbol"]
        sec = elf.get_section_by_name(key)
        data[role] = dict(symbol=key, raw=sec.data().hex(), fields=fields(elf, key))
    filename, = data["location"]["fields"]
    path = elf.get_section_by_name(filename["symbol"]).data()
    at = filename["addend"]
    data["path"] = path[at:at+len(PATH)+1].hex()
    return body, dict(relocations=reloc, compiled_frame=plain(obj.frame(sc, off)), data=data)


def compile_probe(folder, route, deps, negative=False):
    folder.mkdir()
    for name in SOURCES:
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HERE / name, folder / name)
    src = folder / "hip.rs"
    if negative:
        # Force early inlining of the name-to-index helper, preserving source semantics.
        old = src.read_text()
        check(old.count("pub fn idx(") == 1, "counterexample source site")
        src.write_text(old.replace("pub fn idx(", "#[inline(always)]\n    pub fn idx("))
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    flags = [*RUST, "--emit=obj", "--crate-name=hip", "--crate-type=bin", "-Clto=thin",
             "-Csymbol-mangling-version=v0", f"-Ccodegen-units={route.cgu}", "--cfg", route.name]
    if route.name == "central":
        flags.append("-Cllvm-args=--inline-threshold=175")
    tail = ["-Ldependency="+str(deps), "--extern", "tikv_jemallocator="+str(lib), "hip.rs"]
    subprocess.run([*flags, *tail], cwd=folder, check=True)
    found = []
    for f in sorted(folder.glob("hip.hip.*.rcgu.o")):
        raw = f.read_bytes()
        obj = unwind.Object(raw)
        elf = ELFFile(io.BytesIO(raw))
        for names, sc, off, length in obj.functions():
            if "select" in names:
                if negative:
                    found.append((elf.get_section(sc).data(), dict(
                        source_sha256=sha(src.read_bytes()), compiled_frame=plain(obj.frame(sc, off)),
                        relocations=fields(elf, elf.get_section(sc).name))))
                else:
                    found.append(projection(obj, elf, sc, off, length))
    (body, info), = found
    # Cargo hashes path dependencies using the checkout. The command records
    # the unique matched rlib as a variable just like the dependency folder.
    info["command"] = flags + [s.replace(str(lib), "$ALLOC").replace(str(deps), "$DEPS")
                              for s in tail]
    return body, info


def build_fixtures(folder, route):
    exe = folder / ("fixtures-" + route.name)
    cmd = [*RUST, "--cfg", "fixtures", "--cfg", route.name, "hip.rs", "-o", str(exe)]
    subprocess.run(cmd, cwd=HERE, check=True)
    return exe


def bindings(route):
    """Expected ELF symbol fragments, relocation types and destinations, in instruction order."""
    m6, m7, m8, m12, m13 = route.maps
    panic = [(".rodata.", 2, UNWRAP), (".data.rel.ro.", 2, VTABLE),
             (".data.rel.ro.", 2, LOCATION), ("13unwrap_failed", 9, 0x64df6a0)]
    drop = ("8RowError", 4, ROW_DROP)
    stop = ("16panic_in_cleanup", 9, 0x64df4c0)
    return [
        (".rodata.select", 2, route.table), ("6singleKh8_", 4, m8),
        ("resolve", 9, 0x64e6c48), ("9from_iter", 4, route.pair),
        ("6singleKhd_", 4, m13), ("6singleKh7_", 4, m7), ("4coin", 4, route.coin),
        ("lookup", 9, 0x64e6a68), ("lookup", 9, 0x64e6a68), drop,
        ("6singleKhc_", 4, m12), ("_rjem_sdallocx", 9, 0x64df4a0),
        ("12insert_entry" if route.name == "central" else "3hip6insert", 4, route.insert),
        ("6singleKh6_", 4, m6), ("3hip5Error", 4, route.drop),
        *panic, *panic, *panic, drop, stop, drop, stop, drop, stop,
        ("4Drop4drop", 4, route.drop_set), ("_Unwind_Resume", 4, PLT), stop,
    ]


def place(image, route, raw, rel):
    check(len(raw) == route.length and len(rel) == 36, "source extent or field count")
    placed = bytearray(raw)
    inst = {i.address+i.size-4: i for i in MD.disasm(raw, 0)}
    syms, dests, rows = {}, {}, []
    for r, (token, kind, target) in zip(rel, bindings(route), strict=True):
        off, name = r["offset"], r["symbol"]
        check((r["kind"], r["addend"], r["width"]) == (kind, -4, 4), "unexpected ELF field")
        check(token in name and raw[off:off+4] == bytes(4), "source symbol or unplaced operand")
        check(syms.setdefault(name, target) == target and dests.setdefault(target, name) == name,
              "symbol maps to multiple roles")
        op = inst[off]
        if kind in (2, 9):
            check(op.mnemonic == ("lea" if kind == 2 else "call") and op.disp_size == 4 and
                  op.address+op.disp_offset == off and "rip" in op.op_str, "RIP data reference")
        else:
            check(op.mnemonic == "call" and op.imm_size == 4 and op.address+op.imm_offset == off,
                  "direct call")
            if target != PLT:
                check(image.frame(target)["range"] > 0, "direct callee FDE")
        if kind == 9:
            check(image.slots[target] == hex(SLOTS[target]), "indirect call referent")
        value = target + r["addend"] - route.start - off
        struct.pack_into("<i", placed, off, value)
        rows.append(dict(offset=off, destination=target, referent=SLOTS.get(target), value=value))
    check(all(s in rel[3]["symbol"] for s in ("8BTreeSet", "8IntoIter", "Kj2_")), "two-key array")
    check(all(s in rel[33]["symbol"] for s in ("8BTreeMap", "3Key", "9SetValZST")), "set drop")
    return bytes(placed), rows


def table_and_data(image, route, info, raw):
    data = info["data"]
    rel = info["relocations"]
    table = data["table"]
    check(table["symbol"] == ".rodata.select" and table["raw"] == bytes(72).hex() and
          len(table["fields"]) == 18, "complete 18-cell jump table")
    starts = {i.address for i in MD.disasm(raw, 0)}
    linked, cases = bytearray(), []
    for i, r in enumerate(table["fields"]):
        check((r["offset"], r["width"], r["kind"], r["symbol"]) ==
              (4*i, 4, 2, ".text.select"), "local PC32 table field")
        target = route.start + r["addend"] - 4*i
        check(target-route.start in starts, "case must start at an instruction")
        linked.extend(struct.pack("<i", target-route.table))
        cases.append(target)
    check(bytes(linked) == section(image, ".rodata", route.table, 72), "jump table destination")
    for role, name, addr, n in (("message", ".rodata", UNWRAP, 43), ("vtable", ".data.rel.ro", VTABLE, 32),
                                ("location", ".data.rel.ro", LOCATION, 24)):
        check(bytes.fromhex(data[role]["raw"]) == section(image, name, addr, n), role+" extent or bytes")
    check(data["message"]["fields"] == [], "unexpected message relocation")
    check(bytes.fromhex(data["path"]) == section(image, ".rodata", FILENAME, 38) == PATH.encode()+b"\0",
          "panic Location source path")
    file_ref, = data["location"]["fields"]
    check((file_ref["offset"], file_ref["kind"], file_ref["width"], file_ref["addend"]) == (0, 1, 8, 0),
          "filename reference")
    drop, debug = data["vtable"]["fields"]
    check(drop["symbol"] == rel[9]["symbol"] and "8RowError" in debug["symbol"] and
          "5Debug3fmt" in debug["symbol"], "vtable roles")
    for r, off in [(drop, 0), (debug, 24)]:
        check((r["offset"], r["kind"], r["width"], r["addend"]) == (off, 1, 8, 0),
              "vtable ABS64 field")
    return bytes(linked), cases


def require_equal(expected, got):
    check(expected == got, "byte corruption or wrong extent")


def reject_mutations(checker, original):
    for i in range(len(original)+2):
        if i < len(original):
            bad = bytearray(original)
            bad[i] ^= 1
        elif i == len(original):
            bad = original[:-1]
        else:
            bad = original+b"\x00"
        try:
            checker(bytes(bad))
        except ValueError:
            continue
        raise ValueError(f"accepted changed byte or extent {i}")
    return len(original)+2


def must_fail(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError("accepted a redirected edge or changed relocation")


def relocation_controls(image, route, raw, info):
    """Challenge the operand and table checks with structurally plausible wrong references."""
    n = 0
    for i, r in enumerate(info["relocations"]):
        for key, value in (("addend", -3), ("kind", 4 if r["kind"] == 9 else 9)):
            altered = copy.deepcopy(info["relocations"])
            altered[i][key] = value
            must_fail(lambda: place(image, route, raw, altered))
            n += 1
    for a, b in ((1, 5), (2, 7), (9, 14), (16, 17)):
        altered = copy.deepcopy(info["relocations"])
        altered[a]["symbol"], altered[b]["symbol"] = altered[b]["symbol"], altered[a]["symbol"]
        must_fail(lambda: place(image, route, raw, altered))
        n += 1
    for i in range(18):
        altered = copy.deepcopy(info)
        fields = altered["data"]["table"]["fields"]
        # Redirect to a different real landing. Preserve the PC32 addend convention.
        j = 2 if i < 2 else 0
        fields[i]["addend"] = fields[j]["addend"] + 4*(i-j)
        must_fail(lambda: table_and_data(image, route, altered, raw))
        n += 1
    return n


def assess(image, route, raw, info, offset, negative, counter):
    want = image.frame(route.start)
    check(want["range"] == route.length, "selector FDE extent")
    target = image.body(route.start, route.length)
    check(all(info["compiled_frame"][k] == plain(want)[k] for k in unwind.FIELDS),
          "CFI/CIE/LSDA mismatch")
    placed, rows = place(image, route, raw, info["relocations"])
    require_equal(placed, target)
    stats = bp.compare(raw, target, info["relocations"])
    check(stats["relocation_qualified"], "unexplained code mismatch")
    table, cases = table_and_data(image, route, info, raw)
    controls = {"wrong_references": relocation_controls(image, route, raw, info)}
    for label, compiled, observed in (("code", placed, target),
                                      ("table", table, section(image, ".rodata", route.table, 72)),
                                      ("cfa", bytes.fromhex(info["compiled_frame"]["cfa"]), want["cfa"]),
                                      ("lsda", bytes.fromhex(info["compiled_frame"]["lsda"]), want["lsda"])):
        controls[label] = reject_mutations(lambda b: require_equal(compiled, b), observed)
    check(len(negative) == route.length + 9 and len(counter["relocations"]) == 36,
          "early inlining no longer distinguishes the candidate")
    counter = dict(**counter, raw_hex=negative.hex(), bytes=len(negative), sha256=sha(negative))
    record = dict(start=route.start, end=route.start+route.length, copy=route.name, source_offset=offset,
                  source_body_sha256=sha(raw), target_body_sha256=sha(target), target_hex=target.hex(),
                  target_frame=plain(want), comparison=stats, placed_sha256=sha(placed),
                  bindings=rows, callers=xrefs(image, route), table_va=route.table, cases=cases,
                  table_sha256=sha(table), controls=controls, early_inline=counter, **info)
    return record, table


def registry(records):
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence = prefix+"/records.json"
    code, tables = [], []
    for i, (route, r) in enumerate(zip(ROUTES, records, strict=True)):
        unique = "node115-i3924-ad23-hipkeys-"+format(route.start, "x")
        title = "HIP-3 admission key selector ("+route.name+")"
        common = dict(target="node115", component="action-dispatch", evidence=evidence)
        code.append(dict(
            id=unique, label=title, start=r["start"], end=r["end"],
            source_kind="first-party clean-room rebuild",
            boundary_basis="Full #115 FDE, post-ThinLTO STT_FUNC, caller xrefs, table and unwind",
            source=dict(path=prefix+"/bodies.bin", encoding="binary", offset=r["source_offset"],
                        length=route.length, body_sha256=r["source_body_sha256"]),
            target_body_sha256=r["target_body_sha256"],
            relocations=dict(path=evidence, pointer=["records", i, "relocations"]), **common))
        tables.append(dict(
            id=unique+"-table", label=title+" jump table", section=".rodata",
            address=route.table, size=72, target_body_sha256=r["table_sha256"],
            source_kind="rustc 1.95.0 PC32 cells at #115 VAs",
            boundary_basis="Entire compiler jump table, 18 local destinations checked against instruction starts",
            source=dict(path=prefix+"/tables.bin", encoding="binary", offset=72*i, length=72,
                        body_sha256=r["table_sha256"]), relocations=None, **common))
    return dict(schema_version=1, windows=code), dict(schema_version=1, windows=[], data_windows=tables)


def fingerprint():
    return {name: sha((HERE / name).read_bytes()) for name in (*SOURCES, "vectors.py", "verify.py")}


def inputs():
    return {f.relative_to(ROOT).as_posix(): sha(f.read_bytes()) for f in
            [HARNESS/"Cargo.lock", HARNESS/"Cargo.toml", HARNESS/"main.rs",
             *[ROOT/"tools"/name for name in ("unwind_compare_115.py", "byte_progress.py", "x86_115.py",
                                               "elf_index.py", "fde_extents.py")]]}


def rebuild(image, work):
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in rust and "LLVM version: 22.1.2" in rust and
          "host: x86_64-unknown-linux-gnu" in rust, "use rustc 1.95.0 Linux x86-64")
    check(sha((HARNESS/"Cargo.lock").read_bytes()) == LOCK, "allocator lock")
    dest = work/"target-vault"
    subprocess.run(CARGO, cwd=HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(dest)))
    deps = dest/"release/deps"
    exe, records = {}, []
    bodies, tables = bytearray(), bytearray()
    with tempfile.TemporaryDirectory(dir=work) as stage:
        tmp = Path(stage)
        for route in ROUTES:
            first = compile_probe(tmp/(route.name+"-1"), route, deps)
            second = compile_probe(tmp/(route.name+"-2"), route, deps)
            check(first == second, "nonreproducible code, fields, data or unwind")
            raw, info = first
            bad, counter = compile_probe(tmp/(route.name+"-early"), route, deps, True)
            row, table = assess(image, route, raw, info, len(bodies), bad, counter)
            records.append(row)
            tables.extend(table)
            bodies.extend(raw)
            exe[route.name] = build_fixtures(tmp, route)
        vectors, counts = differential(x86_115.Image(image.data), exe)
    doc = dict(target_sha256=SHA, reference_commit=BASE, target=unwind.TARGET,
               rust=rust, python=platform.python_version(), capstone=capstone.__version__,
               pyelftools=elftools.__version__, cargo_build=CARGO,
               source_files=fingerprint(), inputs=inputs(), anchors=anchors(image), records=records,
               vectors_sha256=sha(vectors), differential=counts)
    return doc, bytes(bodies), bytes(tables), vectors


def replay(image):
    doc = bp.loads_evidence((HERE/"records.json").read_bytes())
    bodies = (HERE/"bodies.bin").read_bytes()
    tables = (HERE/"tables.bin").read_bytes()
    vectors = (HERE/"vectors.tsv").read_bytes()
    check(doc["target_sha256"] == SHA and doc["source_files"] == fingerprint() and
          doc["inputs"] == inputs() and doc["anchors"] == anchors(image), "stale evidence")
    offset = 0
    for i, (r, route) in enumerate(zip(doc["records"], ROUTES, strict=True)):
        raw = bodies[offset:offset+route.length]
        info = {k: r[k] for k in ("relocations", "compiled_frame", "data", "command")}
        counter = {k: r["early_inline"][k] for k in ("source_sha256", "compiled_frame", "relocations", "command")}
        negative = bytes.fromhex(r["early_inline"]["raw_hex"])
        row, table = assess(image, route, raw, info, offset, negative, counter)
        check(row == r and table == tables[i*72:i*72+72], "stored comparison")
        offset += len(raw)
    check(len(bodies) == offset and len(tables) == 72*len(ROUTES) and doc["vectors_sha256"] == sha(vectors),
          "stored extents or fixtures")
    return doc, bodies, tables, vectors


def main():
    p = argparse.ArgumentParser(description=__doc__)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--write", action="store_true", help="rebuild and refresh packet files")
    modes.add_argument("--static", action="store_true", help="recheck saved comparisons without rustc")
    p.add_argument("--emit-shard", action="store_true", help="write the code registration shard")
    args = p.parse_args()
    image = read_target()
    work = ROOT/"work"/"hipkeys"
    work.mkdir(exist_ok=True, parents=True)
    print(HERE.name, "RE-010 #3924 | Linux x86-64 node #115", SHA, flush=True)
    doc, bodies, tables, vectors = replay(image) if args.static else rebuild(image, work)
    code, data = registry(doc["records"])
    for name, blob in [("records.json", encode(doc)), ("bodies.bin", bodies), ("tables.bin", tables),
                       ("vectors.tsv", vectors), ("data-shard.json", encode(data))]:
        if args.write:
            (HERE/name).write_bytes(blob)
        check((HERE/name).read_bytes() == blob, name+" differs")
    if args.emit_shard:
        SHARD.write_bytes(encode(code))
    if SHARD.is_file():
        check(bp.loads_evidence(SHARD.read_bytes()) == code, "code shard differs")
    print("reference", BASE, "| checks", "static replay" if args.static else "two builds plus early-inline and fixtures")
    print(doc["rust"].strip())
    print("Python", doc["python"], "Capstone", doc["capstone"], "pyelftools", doc["pyelftools"])
    for r in doc["records"]:
        stat = r["comparison"]
        print(r["copy"], hex(r["start"]), hex(r["end"]), stat["raw_equal_bytes"], "/", stat["bytes"],
              "raw,", stat["non_relocation_bytes"], "outside", len(r["relocations"]), "fields,",
              "18 table cells, CIE CFA LSDA equal, early-inline", r["early_inline"]["bytes"], "bytes")
        print("  negative controls", r["controls"], "differential", doc["differential"][r["copy"]])
    metrics = bp.summarize([row["comparison"] for row in doc["records"]])
    print("code totals", metrics)
    print("bodies.bin", sha(bodies), "tables.bin", sha(tables), "vectors.tsv", sha(vectors))


if __name__ == "__main__":
    main()
