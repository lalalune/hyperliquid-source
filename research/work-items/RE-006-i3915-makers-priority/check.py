#!/usr/bin/env python3
"""RE-006. Rebuild both priority functions and resolve their real object relocations."""
import argparse
from collections import Counter
import json
from pathlib import Path
import platform
import struct
import subprocess
import shutil
import sys
import tempfile

import capstone as cs
from capstone import x86_const as reg
from probes import HERE, STARTS, table_records, verify_probes, mutation_checks
from replay import ROOT, TARGET, SLOTS, require, x
from verify import RUSTC, get, listing, decode, rip, externals, functions, eh_frame_records, sha
from byte_progress import compare, load_coverage

BUILD = ["rustc", "--edition=2021", "--crate-name", "priority", "--crate-type=lib",
         "-Copt-level=3", "-Coverflow-checks=yes", "-Crelocation-model=pie",
         "-Ccodegen-units=16", "-Csave-temps", "-Cllvm-args=-inline-threshold=70"]
TEST = ["rustc", "--edition=2021", "--cfg", "test", "-Copt-level=2", "-Coverflow-checks=yes"]
PACKET = HERE.relative_to(ROOT).as_posix()
SOURCE = PACKET + "/bodies.bin"
EVIDENCE = PACKET + "/records.json"
SHARD = ROOT/"research"/"byte-windows"/"ob-makers.json"
DEX_DROP, ERROR_DROP = 0x44e0810, 0x57e1600
FIND, SCALE = 0x45547e0, 0x3c4b280
DIRECT = {
    "drop_in_place$LT$priority..Error$GT$": ERROR_DROP,
    "drop_in_place$LT$priority..LookupFailure$GT$": DEX_DROP,
    "VecDeque$LT$T$C$A$GT$16binary_search_by": FIND,
    "8Decimals5scale": SCALE, "_Unwind_Resume": 0x63f0a50,
}
GOT = {"spot_price": 0x64e7168, "spot_quote": 0x64e7810, "ceil": 0x64e7858,
       "__udivti3": 0x64dfaf8, "option13unwrap_failed": 0x64df830,
       "result13unwrap_failed": 0x64df6a0, "panic_in_cleanup": 0x64df4c0}
# Constants identified by value, independent of instruction or symbol order.
CONSTANTS = {
    struct.pack("<d", 100_000_000.0): 0x458cd0, struct.pack("<d", 1.01): 0x4590b8,
    struct.pack("<IIII", 0x43300000, 0x45300000, 0, 0): 0x451210,
    struct.pack("<dd", 2**52, 2**84): 0x450170,
    struct.pack("<d", float("inf")): 0x459010, struct.pack("<d", 2**64): 0x459090,
    struct.pack("<d", 2**63): 0x459360, struct.pack("<d", 2**64-2048): 0x458d58,
}
LOCATIONS = {0x64768d8: ("l1/src/spot_meta.rs", 119, 33),
             0x6476a48: ("l1/src/spot_meta.rs", 1206, 57),
             0x648b990: ("l1/src/dex_registry/clearinghouses.rs", 11, 29)}


class Unit:
    """Local symbol values, section contents and associated data relocations."""
    def __init__(self, blob):
        self.blob = blob
        sections = x.sections(blob)
        self.by_name = {s["name"]: s for s in sections}
        self.symbols = {}
        table = self.data(".symtab")
        strings = self.data(".strtab")
        self.names = []
        for off in range(0, len(table), 24):
            at, info, _, idx, value, n = struct.unpack_from("<IBBHQQ", table, off)
            section = sections[idx]["name"] if idx < len(sections) else None
            name = strings[at:strings.index(b"\0", at)].decode() if at else section
            self.names.append(name)
            if name:
                self.symbols[name] = (section, value, n, info & 15)

    def data(self, section):
        s = self.by_name[section]
        return self.blob[s["offset"]:s["offset"]+s["size"]]

    def refs(self, section):
        if ".rela"+section not in self.by_name:
            return []
        return [(pos, info & 0xffffffff, add, self.names[info >> 32])
                for pos, info, add in struct.iter_unpack("<QQq", self.data(".rela"+section))]

    def root(self, name, length):
        section, offset, n, kind = self.symbols[name]
        require((section, offset, n, kind) == (".text."+name, 0, length, 2), f"FUNC {name}")
        actual = self.data(section)
        require(len(actual) == n, "one complete section")
        return actual

    def resolve_data(self, image, sym):
        section, value, _, _ = self.symbols[sym]
        data = self.data(section)[value:]
        if sym.startswith(".LCPI"):
            size = 16 if section.endswith("cst16") else 8
            raw = data[:size]
            target = CONSTANTS[raw]
            require(get(image, target, size) == raw, "constant bytes")
            return target, {"constant": raw.hex()}
        if len(data) == 43:
            require(data == get(image, 0x7d3212, 43), "result diagnostic")
            return 0x7d3212, {"diagnostic": data.decode()}
        refs = self.refs(section)
        if len(data) == 32:
            require(struct.unpack("<4Q", data) == (0, 112, 16, 0), "vtable layout")
            require([(p, k, v) for p, k, v, s in refs] == [(0, 1, 0), (24, 1, 0)], "vtable refs")
            require("drop_in_place$LT$priority..LookupFailure" in refs[0][3]
                    and "priority..LookupFailure" in refs[1][3] and "3fmt17h" in refs[1][3],
                    "vtable drop/debug")
            # externals() checked the target vtable's values and function anchors.
            return 0x648c5f8, {"layout": [112, 16], "rust_refs": refs,
                               "target_refs": [hex(DEX_DROP), "0x46ef6d0"]}
        require(len(data) == 24 and len(refs) == 1, "Location layout")
        _, length, line, col = struct.unpack("<QQII", data)
        [(pos, kind, add, text)] = refs
        require((pos, kind) == (0, 1), "Location pointer")
        file = self.data(text)[add:add+length].decode()
        require(file == "lib.rs", "independent source path")
        source = (HERE/file).read_text(encoding="utf-8").splitlines()[line-1]
        require(source[col-1:].startswith("unwrap("), "source location")
        if "checked(self)" in source:
            target = 0x6476a48
        elif "tokens.get" in source:
            target = 0x64768d8
        else:
            require("LookupFailure::UnknownDex" in (HERE/file).read_text(encoding="utf-8").splitlines()[line-2],
                    "dex source location")
            target = 0x648b990
        require(image.location(target, image.relative()) == LOCATIONS[target], "target location")
        return target, {"rust_location": [file, line, col], "target_location": LOCATIONS[target]}


def build(path, source=HERE):
    path.mkdir()
    subprocess.run(BUILD+["lib.rs", "--out-dir", path], cwd=source, check=True)
    code, objects = {}, {}
    for obj in sorted(path.glob("priority.priority.*.rcgu.o")):
        data = obj.read_bytes()
        for name, (body, relocations) in functions(data):
            if name in ("small", "large") or "16binary_search_by" in name or "8Decimals5scale" in name:
                require(name not in code, "duplicate symbol")
                code[name] = (body, relocations)
                objects[name] = Unit(data)
    require(len(code) == 4, f"function set {list(code)}")
    return code, objects


def same_target(image, addr, size):
    require(image.exact_fde(addr) == (addr, addr+size), f"FDE {addr:#x}")
    return get(image, addr, size)


def match_label(symbol, labels):
    [dest] = [va for label, va in labels.items() if label in symbol]
    return dest


def place(image, addr, name, compiled):
    functions_by_name, units = compiled
    body, rows = functions_by_name[name]
    unit = units[name]
    require(body == unit.root(name, len(body)), "symbol extraction")
    require(rows == unit.refs(".text."+name), "section relocation order")
    target = same_target(image, addr, len(body))
    result = bytearray(body)
    ins = decode(body, addr)
    t_ins = decode(target, addr)
    require([i.address for i in ins] == [i.address for i in t_ins], "instruction continuity")
    fields = {}
    for i, actual in zip(ins, t_ins):
        if i.mnemonic == "call" and i.operands[0].type == reg.X86_OP_IMM:
            require(i.imm_size == 4, "rel32 call")
            fields[i.address-addr+i.imm_offset] = (4, actual.operands[0].imm)
        if rip(i):
            # Capstone 5 reports disp_size=2 on some 66-prefixed SSE
            # instructions. Require the encoded disp32 and exact byte boundaries.
            require(i.disp_offset + 4 == i.size and actual.disp_offset == i.disp_offset and
                    struct.unpack_from("<i", actual.bytes, actual.disp_offset)[0] == actual.disp,
                    "RIP displacement width")
            fields[i.address-addr+i.disp_offset] = (9 if i.mnemonic == "call" else 2, rip(actual))
        if i.mnemonic.startswith("j"):
            require(i.operands[0].imm in {k.address for k in ins}, "internal branch")
    require(set(fields) == {r[0] for r in rows}, "complete relocation inventory")
    mapping, relocations = {}, []
    for pos, kind, add, sym in rows:
        require(body[pos:pos+4] == bytes(4) and add == -4, "ELF RELA")
        note = {}
        if kind == 4:
            dest = match_label(sym, DIRECT)
            if dest in (FIND, SCALE):
                [key] = [k for k in functions_by_name if
                         ("16binary_search_by" if dest == FIND else "8Decimals5scale") in k]
                require(units[key].symbols[sym] == units[key].symbols[key], "nested FUNC alias")
                if key != sym:
                    note["alias_of"] = key
            if dest == DEX_DROP:
                require(image.exact_fde(dest)[1]-dest == 842, "lookup drop FDE")
            if dest == ERROR_DROP:
                require(image.exact_fde(dest)[1]-dest == 842, "priority drop FDE")
        elif kind == 9:
            dest = match_label(sym, GOT)
            require(image.relative()[dest] == SLOTS[dest], "GOT addend")
            note["points_to"] = hex(SLOTS[dest])
        else:
            require(kind == 2, "relocation kind")
            dest, note = unit.resolve_data(image, sym)
        require(mapping.setdefault(sym, dest) == dest, "one destination per object symbol")
        require(fields[pos] == (kind, dest), f"target operand {addr+pos:#x}")
        struct.pack_into("<i", result, pos, dest + add - (addr+pos))
        relocations.append(dict(offset=pos, width=4, kind=kind, addend=add, symbol=sym,
                                destination=hex(dest), **note))
    require(result == target, f"whole placed body {addr:#x}")
    stats = compare(body, target, relocations)
    require(stats["relocation_qualified"], "out-of-field differences")
    return body, bytes(result), {"symbol": name, "target_va": hex(addr), "source_sha256": sha(body),
                                 "placed_sha256": sha(result), "relocations": relocations,
                                 "instructions": len(ins), "comparison": stats}


def callers(image):
    claims = [(0x50bdcd0, 0x50bddaf, STARTS[0]), (0x556c920, 0x556c9f8, STARTS[0]),
              (0x50be0f0, 0x50be1cf, STARTS[1]), (0x556c460, 0x556c538, STARTS[1])]
    for root, site, dest in claims:
        n = image.exact_fde(root)[1]-root
        [call] = [i for i in decode(get(image, root, n), root) if i.address == site]
        require(call.mnemonic == "call" and call.operands[0].imm == dest, "caller")
    return [[hex(v) for v in row] for row in claims]


def rebuild(image, first, second, work):
    require(first[0] == second[0], "clean builds changed bytes or relocations")
    externals(image)
    roots = set(STARTS + [SCALE, FIND])
    frames = {f["start"]: f for f in eh_frame_records(image.blob, image.sections)[1] if f["start"] in roots}
    records = {"target": TARGET, "callers": callers(image), "records": [], "nested": []}
    shard = {"schema_version": 1, "windows": []}
    [scale] = [k for k in first[0] if "8Decimals5scale" in k]
    [find] = [k for k in first[0] if "16binary_search_by" in k]
    bodies = bytearray()
    for addr, name, length in [(SCALE, scale, 140), (FIND, find, 289),
                               (STARTS[0], "small", 957), (STARTS[1], "large", 957)]:
        raw, placed, row = place(image, addr, name, first)
        require((raw, placed, row) == place(image, addr, name, second), "clean rebuild changed placements")
        require(len(raw) == length, "unexpected body length")
        frame = frames[addr]
        row["fde"] = {k: hex(v) if v is not None else None for k, v in frame.items()}
        row["file_offset"] = hex(image.offset(addr))
        stats = row["comparison"]
        print(f"{addr:#x} {name} {row['instructions']} instructions; raw={stats['raw_equal_bytes']}/{length} "
              f"non-relocation={stats['equal_non_relocation_bytes']}/{stats['non_relocation_bytes']} "
              f"placed={length}/{length}, {len(row['relocations'])} validated fields")
        if addr not in STARTS:
            records["nested"].append(row)
            continue
        require(row["instructions"] == 214 and len(row["relocations"]) == 28, "priority census")
        require(Counter(r["kind"] for r in row["relocations"]) == {4: 8, 9: 7, 2: 13}, "relocation classes")
        ls = first[1][name].data(".gcc_except_table."+name)
        require(ls == second[1][name].data(".gcc_except_table."+name)
                and ls == get(image, frame["lsda"], 36), "LSDA equality")
        pads = table_records(ls)
        row["lsda"] = {"sha256": sha(ls), "unrelocated_bytes": ls.hex(), "calls": pads}
        row.update(start=addr, end=addr+length, source_offset=len(bodies),
                   source_body_sha256=sha(raw), target_body_sha256=sha(placed))
        bodies.extend(raw)
        j = len(records["records"])
        records["records"].append(row)
        shard["windows"].append({
            "id": f"node115-re006-maker-priority-{addr:x}",
            "label": f"Perpetual execution and resting priority amount ({name} layout, {addr:#x})",
            "component": "orderbook", "target": "node115", "start": addr, "end": addr+length,
            "target_body_sha256": sha(placed),
            "source": {"path": SOURCE, "encoding": "binary", "offset": row["source_offset"],
                       "length": length, "body_sha256": sha(raw)},
            "source_kind": "Independent Rust 1.95.0 priority calculation",
            "boundary_basis": "Complete node #115 .text FDE and entire Rust STT_FUNC, all ELF relocation targets checked",
            "evidence": EVIDENCE, "relocations": {"path": EVIDENCE, "pointer": ["records", j, "relocations"]},
        })
    with (work/"comparison.txt").open("w") as stream:
        for row in records["records"]:
            addr = int(row["target_va"], 16)
            stream.write(f"\n# node #115 {addr:#x} and byte-identical placed Rust\n")
            listing(stream, decode(get(image, addr, 957), addr))
            stream.write(f"\n# unplaced Rust {row['symbol']}\n")
            listing(stream, decode(first[0][row["symbol"]][0], 0))
    return records, shard, bodies, pads


def negative(image, temp, records, bodies):
    # Removing the zero variant changes the Rust Result niche. The resulting
    # wrong success tag must fail outside relocation fields in both functions.
    source = temp/"incorrect"
    source.mkdir()
    text = (HERE/"lib.rs").read_text(encoding="utf-8")
    require(text.count("    General = 0,\n") == 1, "niche control")
    (source/"lib.rs").write_text(text.replace("    General = 0,\n", ""), encoding="utf-8")
    mutant, _ = build(temp/"niche", source)
    negatives = {}
    for rec in records["records"]:
        name = rec["symbol"]
        addr = int(rec["target_va"], 16)
        raw, rels = mutant[name]
        require([r[0] for r in rels] == [r["offset"] for r in rec["relocations"]], "control fields")
        wrong = compare(raw, get(image, addr, 957), rec["relocations"])
        require(wrong["non_relocation_difference_offsets"] == [0x347, 0x348]
                and raw[0x347:0x349] == b"\x3d\0", "missing wrong-niche rejection")
        # Redirect every relocation in isolation and demand a full-body mismatch.
        start = rec["source_offset"]
        clean = bodies[start:start+957]
        require(sha(clean) == rec["source_sha256"], "corruption control source")
        for changed in rec["relocations"]:
            linked = bytearray(clean)
            for r in rec["relocations"]:
                target = int(r["destination"], 16) + (8 if changed is r else 0)
                value = target + r["addend"] - addr - r["offset"]
                struct.pack_into("<i", linked, r["offset"], value)
            require(linked != get(image, addr, 957), "changed placement accepted")
            require(compare(clean, linked, rec["relocations"])["relocation_qualified"],
                    "control must show why the raw field mask is insufficient")
        negatives[name] = {"removed_zero_variant": wrong["non_relocation_difference_offsets"],
                           "wrong_success_tag": "0x3d", "changed_fields": len(rels)}
    print("wrong Result niche rejected twice; incorrect field placements rejected", sum(
        e["changed_fields"] for e in negatives.values()))
    return negatives


def test_shard(work):
    """Use the stock coverage reader against this shard in an isolated scratch tree."""
    with tempfile.TemporaryDirectory(dir=work) as folder:
        base = Path(folder)
        paths = {EVIDENCE: work/"records.json", SOURCE: work/"bodies.bin"}
        shard = SHARD.relative_to(ROOT).as_posix()
        artifact = x.BINARY.relative_to(ROOT).as_posix()
        fixture = {"schema_version": 1, "targets": {"node115": {"path": artifact, "sha256": TARGET}},
                   "shards": [shard], "windows": [],
                   "evidence_sha256": {k: sha(v.read_bytes()) for k, v in paths.items()}}
        for dest, src in {**paths, shard: work/SHARD.name, "provenance/artifacts.json": ROOT/"provenance/artifacts.json",
                          artifact: x.BINARY}.items():
            (base/dest).parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(src, base/dest)
        (base/"sample.json").write_text(json.dumps(fixture), encoding="utf-8")
        summary = load_coverage(base, "sample.json", [{"id": "orderbook", "artifact": "node115"}])
        counts = summary["components"]["orderbook"]
        require(counts["bytes"] == 1914 and counts["relocation_qualified_windows"] == 2, "shard counts")
        print("isolated byte_progress", json.dumps(counts, sort_keys=True))


def run():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT/"work"/"re006-i3915-maker-priority")
    args = ap.parse_args()
    work = args.out.resolve()
    require(work.is_relative_to((ROOT/"work").resolve()), "scratch under work")
    work.mkdir(parents=True, exist_ok=True)
    version = subprocess.check_output(["rustc", "-V"], text=True).strip()
    require(version == RUSTC and platform.machine() == "x86_64" and sys.platform == "linux", "host/toolchain")
    print("Linux x86_64", version, "Python", platform.python_version(), "Capstone", cs.__version__)
    print(" ".join(BUILD + ["lib.rs"]))
    print(" ".join(TEST + ["lib.rs"]))
    image = x.load_image(expected=TARGET)
    print("#115", TARGET)
    with tempfile.TemporaryDirectory(dir=work) as path:
        temp = Path(path)
        records, shard, bodies, pads = rebuild(image, build(temp/"first"), build(temp/"second"), work)
        records["rejected"] = negative(image, temp, records, bodies)
    subprocess.run(TEST + ["lib.rs", "-o", work/"fixture"], check=True, cwd=HERE)
    records["replay"] = verify_probes(image, pads, work)
    records["mutations"] = mutation_checks(image, pads)
    (work/"bodies.bin").write_bytes(bodies)
    records["files"] = {name: sha((work/name).read_bytes()) for name in
                        ("inputs.txt", "node.txt", "rust.txt", "comparison.txt", "bodies.bin")}
    for name, doc in (("records.json", records), (SHARD.name, shard)):
        (work/name).write_text(json.dumps(doc, sort_keys=True, indent=2)+"\n", encoding="utf-8")
    test_shard(work)
    for name in (*records["files"], "records.json", SHARD.name):
        print(name, sha((work/name).read_bytes()))


if __name__ == "__main__":
    run()
