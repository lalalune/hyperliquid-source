"""Follow the notional map's Rust symbols and #115 call sites together."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, read_build, uw

P = Path(__file__).resolve().parent
ROOT = 0x3cc5d00
TREE = 0x3892060
DYNAMIC = {
    0x64e9288: 0x36f3280, 0x64e9498: 0x3701c60, 0x64ea1d0: 0x426f5a0,
    0x64df4a0: 0x635de30, 0x64df480: 0x6355830, 0x64df588: 0x635a7a0,
    0x64df498: 0x141e264, 0x64df490: 0x141e251, 0x648baf8: 0x44f75e,
}
# Complete source symbol paths, following relocation indices from pack.
# Two insertion sort instances share a single target. Keep only one.
PATHS = [
    ((), ROOT, "4pack17h"),
    ((0,), 0x4568bd0, "shrink_to"),
    ((0, 6), 0x45228d0, "4drop"),
    ((1,), 0x436d240, "insertion_sort_shift_left"),
    ((3,), 0x36f3280, "driftsort_main"),
    ((3, 2), 0x3e7c1d0, "5drift4sort"),
    ((3, 2, 0), 0x426f5a0, "9quicksort"),
    ((3, 2, 0, 0), 0x4358680, "median3_rec"),
    ((3, 2, 0, 5), 0x439b250, "small_sort_general_with_scratch"),
    ((2,), TREE, "BTreeMap"),
    ((2, 0), 0x3d7d4e0, "SpecFromIter"),
    ((2, 0, 2), 0x43bd910, "do_reserve_and_handle"),
    ((2, 0, 2, 1), 0x43bd550, "finish_grow"),
    ((2, 2), 0x3544bd0, "bulk_push"),
    ((2, 6), 0x3701c60, "driftsort_main"),
    ((2, 6, 2), 0x3e78df0, "5drift4sort"),
]
# Operand start, relocation kind, symbol fragment and target VA or GOT slot.
CALLS = [
    (76, 4, "shrink_to", 0x4568bd0), (136, 4, "insertion_sort_shift_left", 0x436d240),
    (375, 4, "BTreeMap", TREE), (418, 9, "driftsort_main", 0x64e9288),
    (469, 9, "_rjem_sdallocx", 0x64df4a0), (477, 4, "_Unwind_Resume", 0x63f0a50),
]
TREE_DEST = [0x3d7d4e0, 0x64df480, 0x3544bd0, 0x64df4a0, 0x436d240,
             0x64df490, 0x64e9498, 0x64df4a0, 0x63f0a50]


def build(d):
    funcs = read_build(d, "map")
    for obj in sorted(d.glob("map.order.order.*.rcgu.o")):
        for sym, (body, rel) in elf.functions(obj.read_bytes()).items():
            need(sym not in funcs, "duplicate")
            funcs[sym] = body, rel, obj
    return funcs


def caller(t):
    r = t.secs[".rela.dyn"]
    dyn = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.rodata(t, r["addr"], r["size"])) if k == 8}
    for slot, value in DYNAMIC.items():
        need(dyn[slot] == value, "RELATIVE")
        print("RELATIVE", hex(slot), hex(value))
    need(0x4473d10 + t.fde_extent(0x4473d10) == 0x44770e5, "caller FDE")
    need(t.read(0x4476c60, 7) == bytes.fromhex("488d15914e0102")
         and elf.rodata(t, 0x648bb00, 16) == struct.pack("<QII", 37, 218, 43)
         and elf.rodata(t, 0x44f75e, 37) == b"l1/src/clearinghouse/clearinghouse.rs", "Location")
    for site, producer in [(0x4474816, 0x3dd8250), (0x4474aa2, 0x3db8470)]:
        for pc, dest in [(site-16, producer), (site, ROOT)]:
            need(t.read(pc, 5) == b"\xe8" + struct.pack("<i", dest-pc-5), "xref")
        print(hex(site-16), t.read(site-16, 21).hex(), hex(producer), hex(site), hex(ROOT))


def place(body, rel):
    out = bytearray(body)
    for r, (off, kind, role, dest) in zip(rel, CALLS, strict=True):
        need((r["offset"], r["kind"], r["width"], r["addend"]) == (off, kind, 4, -4)
             and role in r["symbol"] and body[off:off+4] == bytes(4), "call binding")
        need(body[off-1] == 0xe8 if kind == 4 else body[off-2:off] == b"\xff\x15", "call form")
        struct.pack_into("<i", out, off, dest-ROOT-off-4)
    return bytes(out)


def controls(t, body, rel, raw):
    placed = place(body, rel)
    need(placed == raw, "placement")
    mask = {j for off, *_ in CALLS for j in range(off, off+4)}
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        c = elf.bp.compare(body, bytes(bad), elf.strip(rel))
        need(c["relocation_qualified"] == (i in mask) and bad != placed, "bit flip")
    for delta in [-1, 1]:
        need(t.read(ROOT+delta, len(raw)) != placed, "boundary")
    for i in range(len(rel)):
        changed = list(rel)
        changed[i] = dict(rel[i], symbol="wrong")
        try:
            place(body, changed)
        except ValueError:
            continue
        raise ValueError("symbol mutation survived")
    print("placed 481/481, rejected 457 ordinary + 24 operand flips, 2 shifts, 6 renamed symbols")


def tree(body, rel, raw):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    left, right = [list(md.disasm(x, 0)) for x in (body, raw)]
    need((len(body), len(raw)) == (383, 384), "tree lengths")
    count = 0
    for a, b in zip(left, right, strict=True):
        if a.mnemonic == "call":
            r = rel[count]
            need(b.mnemonic == "call" and r["offset"] == a.address+a.size-4, "tree call")
            dest = TREE+b.address+b.size+struct.unpack("<i", b.bytes[-4:])[0]
            need(dest == TREE_DEST[count] and (a.bytes[:-4] == b.bytes[:-4] if count != 6
                 else a.bytes[0] == 0xe8 and b.bytes[:2] == b"\xff\x15"), "tree target")
            print("tree", a.address, b.address, r["symbol"], hex(dest))
            count += 1
        elif a.address == 334:
            need(a.mnemonic == b.mnemonic == "jmp" and a.op_str == b.op_str == "0x42", "back edge")
        else:
            need(a.bytes == b.bytes, "tree instruction")
    need(count == len(rel) == 9 and left[-1].address+left[-1].size == len(body)
         and right[-1].address+right[-1].size == len(raw), "tree completeness")
    print("tree instructions", len(left), "direct vs indirect at 329, jmp to +66 at 334 vs 335")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    node = uw.load_target()
    print("node #115", elf.TARGET_SHA256, "capstone", cs.__version__)
    caller(t)
    a, b = [build(Path("work/notional-map-"+s)) for s in "ab"]
    top, = [s for s in a if "4pack17h" in s]
    records = []
    symbols = {}
    for path, addr, role in PATHS:
        sym = top
        for i in path:
            sym = a[sym][1][i]["symbol"]
        symbols[path] = sym
        body, rel, obj = a[sym]
        need(role in sym and (body, rel) == b[sym][:2], "rebuild")
        raw = t.read(addr, t.fde_extent(addr))
        print(hex(addr), sym, len(body), len(raw))
        rec = dict(start=addr, end=addr+len(raw), symbol=sym, source_length=len(body),
                   source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(raw))
        records.append(rec)
        if len(body) != len(raw):
            need(addr in (TREE, 0x3e78df0), "unexpected mismatch")
            if addr == TREE:
                tree(body, rel, raw)
            rec["object_relocations"] = rel
            print("unequal", body.hex(), raw.hex())
            continue
        result = elf.bp.compare(body, raw, elf.strip(rel))
        need(result["raw_equal"] or result["relocation_qualified"], "helper comparison")
        rec.update(result, relocations=elf.resolve(rel, raw, addr))
        print("raw", result["raw_equal_bytes"], "outside", result["equal_non_relocation_bytes"],
              "RELA", len(rel), "targets", [r["resolved"] for r in rec["relocations"]])
        if addr == ROOT:
            rec["source_offset"] = 0
            need(result["raw_equal_bytes"] == 459 and len(raw) == 481, "metrics")
            print("object", body.hex())
            print("target", raw.hex())
            controls(t, body, rel, raw)
            x, y = frame(obj, sym), node.frame(addr)
            need(x == frame(b[sym][2], sym), "frame repeat")
            for k in ("range", "cie", "personality", "lsda", "sites", "types", "filters"):
                need(x[k] == y[k], k)
            need(x["cfa"] == y["cfa"] + bytes(4), "CFA padding")
            print("FDE", hex(y["fde"]), y["personality"], "CFA", x["cfa"].hex(), y["cfa"].hex(),
                  "LSDA", hex(y["lsda_va"]), y["lsda"].hex(), y["sites"])
    need(len({r["start"] for r in records}) == len(PATHS), "duplicate target")
    by_path = {p: r for (p, _, _), r in zip(PATHS, records, strict=True)}
    for p, addr, _ in PATHS[1:]:
        parent = by_path[p[:-1]]
        dest = TREE_DEST[p[-1]] if parent["start"] == TREE else int(parent["relocations"][p[-1]]["resolved"], 16)
        need(DYNAMIC.get(dest, dest) == addr, "helper edge")
    need(a[a[symbols[(2,)]][1][4]["symbol"]][0] == a[symbols[(1,)]][0], "shared insertion")
    data = dict(target="node115", sha256=elf.TARGET_SHA256, records=records)
    for name, blob in [("bodies.bin", a[top][0]), ("records.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (P/name).write_bytes(blob)
        need((P/name).read_bytes() == blob, name)
        print(name, elf.sha(blob))


if __name__ == "__main__":
    main()
