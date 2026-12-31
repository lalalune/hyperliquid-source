"""RE-009 #3923. First map of the live 104-byte ready row. Static comparison."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("drain", HERE.parent / "RE-009-node115-abci-ready-drain/verify.py")
drain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drain)
p, d, require = drain.p, drain.d, drain.require
ROOT, DEDUP, TREE, SHRINK, SORT = 0x2dafd30, 0x2318520, 0x23abf60, 0x24d0960, 0x26c75f0
VEC, GUARD, BULK = 0x22c8f60, 0x2488950, 0x1ce3230
SIZES = {ROOT:297, DEDUP:499, TREE:402, SHRINK:376, SORT:407, VEC:417, GUARD:148, BULK:3287}
p.EXTENTS.update(SIZES)
p.stream.SLOTS.update({0x64e8640:0x4f3b0f0, 0x64e5578:0x36fb2d0, 0x64df490:0x141e251,
                       0x64df588:0x635a7a0})
copy = ("memcpy", 9, 0x64df508)
move = ("memmove", 9, 0x64df568)
free = drain.ret.FREE
alloc = ("malloc", 9, 0x64df480)
oom = ("handle_alloc_error", 9, 0x64df490)
panic = ("5panic", 9, 0x64df730)
sort = ("insertion_sort_shift_left", 4, SORT)
p.FIELDS[ROOT] = [("8dedup_by", 4, DEDUP), ("9from_iter", 4, TREE), ("9shrink_to", 4, SHRINK),
                  sort, ("driftsort_main", 9, 0x64e8640), free, p.RESUME]
p.FIELDS[TREE] = [("SpecFromIter", 4, VEC), alloc, ("9bulk_push", 4, BULK), free, sort, oom,
                  ("driftsort_main", 9, 0x64e5578), free, p.RESUME]
p.FIELDS[SHRINK] = [copy, copy, move, ("realloc", 9, 0x64df588), drain.error, free,
                    ("shrink_to..Guard", 4, GUARD), p.RESUME]
p.FIELDS[SORT] = [("memcmp", 9, 0x64dfb50)]
p.FIELDS[GUARD] = [move, copy]
p.FIELDS[DEDUP] = []
p.FIELDS[VEC] = [free, move, ("do_reserve", 4, 0x231e050), copy, p.RESUME, free, free, p.RESUME]
p.FIELDS[BULK] = [copy, alloc, alloc, alloc, free, move, move, copy, move, copy, oom,
                  (".Lanon.", 2, 0x5cd6a8), (".Lanon.", 2, 0x641fa70), panic, oom,
                  (".Lanon.", 2, 0x4585c0), (".Lanon.", 2, 0x641fae8), panic,
                  (".Lanon.", 2, 0x5cd888), (".Lanon.", 2, 0x641fbd8), panic, oom,
                  (".Lanon.", 2, 0x641fb00), drain.unwrap, free, free, p.RESUME]
FLAGS = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=16", "-Awarnings"]
COMMANDS = [FLAGS+["--crate-type=rlib", "base.rs"],
            FLAGS+["--extern", "base=libbase.rlib", "-Clto=thin", "-Csave-temps",
                   "--crate-type=cdylib", "exch.rs"]]
FILES = [HERE/"ready.rs", HERE.parent/"RE-009-node115-abci-history-promote/growth.rs",
         HERE.parent/"RE-010-i3919-exchange-l1map-from-rows/probe/base/src/lib.rs"]


def read_function(entry, va):
    obj, name, index, start, size = entry
    if va not in (DEDUP, SORT, GUARD):
        rec = p.extract(*entry)
    else:
        sec = obj.sections[index]["name"]
        code = obj.data[sec]
        require(start == 0 and len(code) == size, "section")
        refs = [] if ".rela"+sec not in obj.data else [
            dict(offset=a, kind=k, symbol=s, addend=h, width=4) for a,k,s,h in obj.relocations(sec)]
        pc, = [a for a,k,s,h in obj.relocations(".eh_frame") if (k,s,h) == (2,sec,0)]
        frame = obj.data[".eh_frame"]
        n, = struct.unpack_from("<I", frame, pc-8)
        rec = dict(symbol=name, body=code.hex(), relocations=refs, object_fde=frame[pc-8:pc-4+n].hex())
    if va == BULK:
        rec["data"] = {}
        for ref in rec["relocations"]:
            if ref["kind"] != 2:
                continue
            symbol = ref["symbol"]
            section, raw = drain.data(obj, symbol)
            if section.startswith(".rodata"):
                rec["data"][symbol] = raw.decode()
            else:
                rec["data"].update(drain.constants(obj, {"relocations":[ref]}))
    return rec


def build(change=None):
    base = FILES[2].read_text()
    base = FILES[1].read_text()+base[base.index("pub mod l1x"):].replace("u64, (u64, String)", "[u8; 20], [u64; 9]")
    if change:
        require(base.count(change[0]) == 1, "control source")
        base = base.replace(*change)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"base.rs").write_text(base)
        (Path(tmp)/"exch.rs").write_text(FILES[0].read_text())
        for command in COMMANDS:
            subprocess.run(command, cwd=tmp, check=True)
        objects = [d.Object(f.read_bytes()) for f in sorted(Path(tmp).glob("exch.exch*.o"))]
    funcs = {fn[0]:(o,*fn) for o in objects for fn in o.functions}
    root, = [n for n in funcs if "8rows_map" in n]
    result = {ROOT:read_function(funcs[root], ROOT)}
    entries = {ROOT:funcs[root]}
    for parent, va, i in [(ROOT, DEDUP, 0), (ROOT, TREE, 1), (ROOT, SHRINK, 2), (ROOT, SORT, 3),
                          (TREE, SORT, 4), (TREE, VEC, 0), (TREE, BULK, 2), (SHRINK, GUARD, 6)]:
        name = result[parent]["relocations"][i]["symbol"].removeprefix(".text.")
        entry = funcs[name]
        if va == SORT and va in result:
            prev = entries[va]
            require(prev[0] is entry[0] and prev[2:] == entry[2:], "sort alias")
            result[va]["alias"] = name
            continue
        result[va] = read_function(entry, va)
        entries[va] = entry
        if change and va == DEDUP:
            return result
    return result


def simple(node, va, rec):
    s = p.stream
    s.START, s.END, s.FIELDS = va, va+SIZES[va], p.FIELDS[va]
    metric = s.compare(bytes.fromhex(rec["body"]), rec, p.native(node, va))
    address = s.native_frame(node)
    pos = node.offset(address)
    length, = struct.unpack_from("<I", node.blob, pos)
    frame = node.blob[pos:pos+4+length]
    obj = bytes.fromhex(rec["object_fde"])
    require(struct.unpack_from("<iIB", frame, 8) == (va-address-8, SIZES[va], 0)
            and obj[12:].rstrip(b"\0") == frame[12:].rstrip(b"\0"), "CFI")
    print(hex(va), metric["raw_equal_bytes"], "raw,", metric["non_relocation_bytes"],
          "outside RELA, FDE", hex(address))
    return dict(start=va, comparison=metric, destinations=[f[2] for f in s.FIELDS],
                frame=frame.hex(), frame_address=hex(address), **rec)


def callers(node):
    out = {}
    for _, _, _, _, pred, tree, _ in drain.PATHS:
        for va, off, slot in [(pred, 0x498, 0xd0), (tree, 0x60f, 0xe0)]:
            ins = d.decode(p.native(node, va), va)
            seq = list(ins.values())
            i = list(ins).index(va+off)
            region = seq[i-2:i+20]
            require(region[0].op_str == f"rdi, [rsp + {slot:#x}]" and region[2].op_str == "0x2357040"
                    and region[5].op_str == f"rsi, [rsp + {slot:#x}]" and region[6].op_str == hex(ROOT)
                    and region[2].mnemonic == region[6].mnemonic == "call", "Vec handoff")
            out[hex(va)] = [[hex(x.address), x.bytes.hex(), x.mnemonic+" "+x.op_str] for x in region]
    return out


def main(args):
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 Linux node #115", d.SHA)
    for cmd in COMMANDS:
        print(*cmd)
    result = build()
    require(result == build(), "repeat build")
    imports = {}
    for _, _, slot in [copy, move, *p.FIELDS[SORT]]:
        imports[hex(slot)] = p.stream.imported(node, slot).decode()
    require(list(imports.values()) == ["memcpy", "memmove", "memcmp"], "imports")
    plt = drain.ret.writer.bindings(node)["plt_slot"]
    rows = []
    for va, rec in result.items():
        if va == BULK:
            for ref, (_, _, dest) in zip(rec["relocations"], p.FIELDS[BULK], strict=True):
                if ref["kind"] != 2:
                    continue
                value = rec["data"][ref["symbol"]]
                pos = node.offset(dest)
                if isinstance(value, str):
                    require(value.encode() == node.blob[pos:pos+len(value)], "literal")
                else:
                    n, line, col = struct.unpack_from("<QII", node.blob, pos+8)
                    addr = node.offset(node.relative()[dest])
                    require(value == [node.blob[addr:addr+n].decode(), line, col], "location")
        rows.append(p.verify_body(node, va, rec, 16) if "lsda" in rec else simple(node, va, rec))
    census = drain.ret.writer.census(node, rows[0])
    require(len(census["hits"]) == 2 and sum(v == [hex(x) for x in rows[0]["destinations"]]
            for v in census["hits"].values()) == 1, "census ambiguity")
    anchors = callers(node)
    controls = {}
    for change, va in [(("rows.len() > 64", "rows.len() >= 64"), ROOT),
                       (("std::mem::swap(a, b);", ""), DEDUP)]:
        altered = build(change)
        rec = altered[va]
        code = bytes.fromhex(rec["body"])
        if len(code) == SIZES[va]:
            rec["comparison"] = d.compare(code, p.native(node, va), rec["relocations"])
            require(not rec["comparison"]["relocation_qualified"], "control accepted")
        print(change[0], "rejected at", hex(va), len(code), "B",
              rec.get("comparison", {}).get("non_relocation_difference_offsets", []))
        if va == DEDUP:
            parent = altered[ROOT]
            print("First-wins parent", len(parent["body"])//2, "B")
            require(len(parent["body"])//2 != SIZES[ROOT], "extent control")
            rec["parent"] = parent
        controls[change[0]] = rec
    print("Two builds agree, one insertion sort alias, four timer handoffs")
    report = dict(target_sha256=d.SHA, records=rows, imports=imports, resume_slot=plt,
                  anchors=anchors, census=census, controls=controls,
                  sources={str(f.relative_to(Path.cwd())): d.digest(f.read_bytes()) for f in FILES})
    raw = json.dumps(report, indent=2, sort_keys=True)+"\n"
    if args.write:
        (HERE/"compiled.json").write_text(raw)
    require(raw == (HERE/"compiled.json").read_text(), "replay")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args())
