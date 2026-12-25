"""Place the r seed using only the s seed as a witness for common operands."""
from bisect import bisect_right
from collections import defaultdict
import json
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from check import I, P, R, SEED, shared

PEER = 0x3f65bc0


def read(folder, rows, size):
    (name, body, ops), = [f for f in rows if "next_element_seed" in f[0] and len(f[1]) == size]
    data = shared["base"]["data_refs"](folder, name, [q["offset"] for q, (k, _) in ops if k == "data"])
    fields = []
    for q, (kind, value) in ops:
        off = q["offset"]
        assert q["width"] == 4 and q["addend"] == -4 and body[off:off+4] == bytes(4)
        if kind == "data":
            assert q["kind"] == 2
            raw, text, *pos = data[str(off)]
            if pos:
                assert struct.unpack("<QQII", bytes.fromhex(raw)) == (0, len(text), *pos)
                key = ("location", text, *pos)
            else:
                assert bytes.fromhex(raw) == struct.pack("<QQQQ", 0, 0, 1, 0)
                key = ("vtable", R.short(text))
        else:
            assert kind == "symbol" and q["kind"] in (4, 9)
            key = (kind, value)  # retain the full instantiation hash
        fields.append((q, (q["kind"], *key)))
    return name, body, fields


def remaining_table(table):
    # Take the maximal contiguous run around s. Exclude the whole r FDE
    # from the scan, including every repeated reference to its vtable.
    method = I.pointers[table+24]
    layout = struct.pack("<QQQQ", 0, 0, 1, 0)
    tables = {p-24 for p, v in I.pointers.items() if v == method and I.at(p-24, 32) == layout}
    lo = hi = table
    while lo-32 in tables:
        lo -= 32
    while hi+32 in tables:
        hi += 32
    run = set(range(lo, hi+1, 32))
    print("formatter", hex(method), "tables", len(tables), "run", hex(lo), hex(hi), len(run))
    text, = [s for s in I.sections if s["name"] == ".text"]
    base = text["address"]
    raw = I.at(base, text["size"])
    starts = sorted(I.ends)
    dis = Cs(CS_ARCH_X86, CS_MODE_64)
    refs = defaultdict(list)
    pattern = rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"
    for left, right in ((base, SEED), (I.ends[SEED], base+len(raw))):
        for match in re.compile(pattern).finditer(raw, left-base, right-base):
            site = base + match.start()
            if site+7 > right:
                continue
            addr = site+7+struct.unpack_from("<i", raw, match.start()+3)[0]
            if addr not in run:
                continue
            start = starts[bisect_right(starts, site)-1]
            assert start <= site and site+7 <= I.ends[start]
            refs[start].append((site, addr))
    used = set()
    for start, sites in sorted(refs.items()):
        leas = {i.address for i in dis.disasm(I.body(start), start)
                if i.mnemonic == "lea" and i.size == 7 and "rip" in i.op_str}
        assert all(site in leas for site, _ in sites)
        addr, = {v for _, v in sites}
        assert addr not in used
        used.add(addr)
        print("table", hex(addr), "FDE", hex(start), "LEAs", *(site-start for site, _ in sites))
    assert len(refs) == 190 and PEER in refs
    reserved, = run - used
    assert run - {a for s, sites in refs.items() if s != PEER for _, a in sites} == {table, reserved}
    print("without s two choices", hex(table), hex(reserved), "with s only", hex(reserved))
    return reserved


def replay(folder):
    rows = R.read_objects(folder)
    peer, support, source = read(folder, rows, 981)
    seed, body, fields = read(folder, rows, 1034)
    print("node #115", R.SHA, "peer", hex(PEER), peer, "seed", hex(SEED), seed)
    doc = json.loads((P/"comparison.json").read_text())
    r = R.unpack(doc)[1]
    assert body == (P/"bodies.bin").read_bytes()[r["source_offset"]:][:1034]
    assert r["relocations"] == [q for q, _ in fields]
    comparison = R.compare(support, I.body(PEER), [q for q, _ in source])
    assert comparison["relocation_qualified"] and len(source) == 28
    print("peer", R.digest(support), R.digest(I.body(PEER)), "raw", comparison["raw_equal_bytes"],
          "fixed", comparison["equal_non_relocation_bytes"])
    dest = {}
    for q, key in source:
        off = q["offset"]
        addr = I.operand(PEER, off)
        assert dest.setdefault(key, addr) == addr
        if key[1] == "location":
            _, _, text, line, col = key
            assert I.at(addr, 24) == struct.pack("<QQII", 0, len(text), line, col)
            assert I.at(I.pointers[addr], len(text)) == text.encode()
        print("peer field", off, hex(addr), *key)
    assert set(dest) == {key for _, key in fields}
    placed = bytearray(body)
    pending = []
    for q, key in fields:
        off = q["offset"]
        addr = dest[key]
        if key[1] == "vtable":
            pending.append(q)
            continue
        struct.pack_into("<i", placed, off, addr + q["addend"] - (SEED + off))
        print("placed", off, hex(addr), placed[off:off+4].hex())
    assert len(fields) == 29 and [q["offset"] for q in pending] == [784, 855, 882]
    target = I.body(SEED)
    m = R.compare(bytes(placed), target, pending)
    assert m["relocation_qualified"] and m["equal_non_relocation_bytes"] == 1022
    print("26 predicted", R.digest(placed), "fixed", m["equal_non_relocation_bytes"])
    # Both copies have the same formatter and contents. Their addresses differ.
    table, = {v for k, v in dest.items() if k[1] == "vtable"}
    assert table == 0x647c2d0
    other = remaining_table(table)
    for base in (table, other):
        assert I.at(base, 32) == struct.pack("<QQQQ", 0, 0, 1, 0)
        assert I.pointers[base+24] == 0x38db600
    for q in pending:
        off = q["offset"]
        struct.pack_into("<i", placed, off, table - (SEED + off + 4))
    diffs = [i for i, (x, y) in enumerate(zip(placed, target, strict=True)) if x != y]
    assert diffs == [784, 855, 856, 882, 883]
    print("peer vtable control", hex(table), R.digest(placed), "differences", diffs)
    for q in pending:
        off = q["offset"]
        struct.pack_into("<i", placed, off, other - (SEED + off + 4))
    assert placed == target
    print("conditional on unique table use", hex(other), R.digest(placed), len(placed))
    for q, _ in fields:
        off = q["offset"]
        placed[off] ^= 1
        assert placed != target
        placed[off] ^= 1
    print("rejected single-bit changes in", len(fields), "placed fields")


if __name__ == "__main__":
    replay(Path(sys.argv[1]))
