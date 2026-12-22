"""Withhold each template instance reader in turn."""
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

from resolve import constants
from withhold import R, I, data_candidates, extract, formatter_table


def main(folder):
    print("node #115", R.SHA)
    rows, formats = extract(folder, include_nested=True)
    a = 0x40fa5e0
    pools = data_candidates(rows)
    body, fields = rows.pop(a)
    witness = defaultdict(set)
    for addr, (_, refs) in rows.items():
        for q, key, _, _ in refs:
            if key:
                witness[key].add(I.operand(addr, q["offset"]))
    unit, = folder.glob("vote_json.vote_json.*-cgu.00.rcgu.o")
    index = {key: ("peer", next(iter(dests))) for key, dests in witness.items() if len(dests) == 1}
    defs = R.read_object(unit)[0]
    wanted = {key for _, key, _, _ in fields if key}
    constants(unit, wanted, index)
    # Follow the payload destructor called from the parent. It releases
    # both containers that the child has to clean up on errors.
    key, = [k for k in index if k[1] == "symbol" and "drop_in_place" in k[2]
            and "UnvalidatedNamedOutcomeTemplateInstance" in k[2]]
    dst = index[key][1]
    region = dst >> 16
    (_, drop, ops), = [f for f in defs if f[0] == key[2]]
    assert R.compare(drop, I.body(dst), [q for q, _ in ops])["relocation_qualified"]
    print("drop", hex(dst), R.digest(drop))
    for q, (k, v) in ops:
        ref = q["kind"], k, v
        if k == "symbol" and ref in wanted and q["kind"] == 4 and v != "_Unwind_Resume":
            addr = I.operand(dst, q["offset"])
            assert ref not in index
            index[ref] = "container", addr
            print("container", q["offset"], hex(addr), v)
    for key in sorted(wanted - index.keys()):
        if key[1] != "symbol" or "drop_in_place" not in key[2]:
            continue
        (_, b, ops), = [f for f in defs if f[0] == key[2]]
        hits = [s for s, end in I.ends.items() if end-s == len(b)
                and R.compare(b, I.body(s), [q for q, _ in ops])["relocation_qualified"]]
        calls = [(q["offset"], index[4, k, v][1]) for q, (k, v) in ops
                 if q["kind"] == 4 and k == "symbol" and (4, k, v) in index and v != "_Unwind_Resume"]
        choices = [s for s in hits if all(I.operand(s, off) == dst for off, dst in calls)]
        print("cleanup", key[2], R.digest(b), len(hits), calls, list(map(hex, choices)))
        if len(choices) == 1:
            index[key] = "cleanup", choices[0]
        else:
            assert len(choices) == 7 and "UnvalidatedKeywordToValue" in key[2]
            local, = [s for s in choices if s >> 16 == region]
            index[key] = "region", local
    # Use the call layout of the other two observed map readers. No
    # restriction on map length or starting address in the FDE search.
    containers = {key[-1]: dst for key, (why, dst) in index.items() if why == "container"}
    tree, = [v for k, v in containers.items() if "BTreeMap" in k]
    deque, = [v for k, v in containers.items() if "VecDeque" in k]
    map_key, = [key for key in wanted if key[1] == "symbol" and "..L1Map" in key[2]]
    functions = R.read_objects(folder)
    (_, reader, refs), = [row for row in functions if row[0] == map_key[2]]
    sizes = []
    for visitor in ("visit_seq", "visit_map"):
        symbol, = [v for _, (k, v) in refs if k == "symbol" and visitor in v]
        size, = [len(b) for n, b, _ in functions if n == symbol]
        sizes.append(size)
    hits = []
    for s, end in I.ends.items():
        if end-s < 829 or I.at(s+824, 1) != b"\xe8" or I.operand(s, 825) != tree:
            continue
        if not all(I.at(s+off-1, 1) == b"\xe8" for off in (242, 563, 799)):
            continue
        targets = [I.operand(s, off) for off in (242, 563, 799)]
        lengths = [I.ends[x]-x for x in targets[:2] if x in I.ends]
        print("tree match", hex(s), end-s, list(map(hex, targets)), lengths)
        if targets[2] == deque and lengths == sizes:
            hits.append(s)
    candidate, = hits
    assert I.ends[candidate]-candidate != len(reader)
    print("map inference", hex(candidate), "model", len(reader), R.digest(reader), sizes)
    index[map_key] = "map graph", candidate
    placed = bytearray(body)
    pending, resolved = [], []
    counts = Counter()
    for q, key, kind, v in fields:
        off = q["offset"]
        if key in index:
            basis, dest = index[key]
        elif kind == "strings":
            basis, dest = "slice", pools[kind, tuple(v)]
        elif kind == "vtable":
            site, fmt = formats[a]
            assert off == site
            basis, dest = "formatter", formatter_table(a, fmt)[0]
        else:
            print("pending", off, kind, v)
            pending.append(q)
            continue
        print("place", off, basis, hex(dest))
        counts[basis] += 1
        struct.pack_into("<i", placed, off, dest + q["addend"] - (a+off))
        resolved.append(off)
    target = I.body(a)
    m = R.compare(bytes(placed), target, pending)
    print("result", hex(a), R.digest(placed), dict(counts), len(resolved), m["equal_non_relocation_bytes"])
    assert m["relocation_qualified"] and m["equal_non_relocation_bytes"] == 3661
    assert not pending and placed == target
    assert len(resolved) == 75
    for off in resolved:
        bad = placed.copy()
        bad[off] ^= 1
        assert not R.compare(bytes(bad), target, pending)["relocation_qualified"]
    print("all 75 individual bit changes rejected")


def instance(folder):
    rows, formats = extract(folder, include_nested=True, include_instance=True)
    pools = data_candidates(rows)
    a = 0x40f74a0
    body, fields = rows.pop(a)
    witness = defaultdict(set)
    for addr, (_, refs) in rows.items():
        for q, key, _, _ in refs:
            if key:
                witness[key].add(I.operand(addr, q["offset"]))
    index = {key: ("peer", next(iter(dests))) for key, dests in witness.items() if len(dests) == 1}
    unit, = folder.glob("vote_json.vote_json.*-cgu.00.rcgu.o")
    defs = R.read_object(unit)[0]
    anchor, = {dst for (_, k, name), (_, dst) in index.items()
               if k == "symbol" and "drop_in_place" in name
               and "..outcome..UnvalidatedNamedOutcomeTemplateInstance$GT$" in name}
    needed = {key for _, key, _, _ in fields if key and key[1] == "symbol" and key not in index}
    assert len(needed) == 2
    for key in sorted(needed, key=lambda k: "..Result" in k[2]):
        assert "drop_in_place" in key[2] and "..outcome..UnvalidatedTemplateInstance" in key[2]
        (_, b, ops), = [f for f in defs if f[0] == key[2]]
        hits = [s for s, end in I.ends.items() if end-s == len(b)
                and R.compare(b, I.body(s), [q for q, _ in ops])["relocation_qualified"]]
        calls = [(q["offset"], index[4, k, v][1]) for q, (k, v) in ops
                 if q["kind"] == 4 and k == "symbol" and v != "_Unwind_Resume"]
        assert len(calls) == 2
        choices = [s for s in hits if all(I.operand(s, off) == dst for off, dst in calls)]
        print("instance cleanup", key[2], R.digest(b), len(hits), calls, list(map(hex, choices)))
        if "..Result" not in key[2]:
            choices = [s for s in choices if s >> 16 == anchor >> 16]
        dst, = choices
        index[key] = "cleanup", dst

    placed = bytearray(body)
    counts = Counter()
    for q, key, kind, v in fields:
        off = q["offset"]
        if key in index:
            basis, dest = index[key]
        elif kind == "strings":
            basis, dest = "slice", pools[kind, tuple(v)]
        elif kind == "bytes":
            basis, dest = "literal", pools[kind, v]
        else:
            site, fmt = formats[a]
            assert kind == "vtable" and off == site
            basis, dest = "formatter", formatter_table(a, fmt)[0]
        print("instance", off, basis, hex(dest))
        counts[basis] += 1
        struct.pack_into("<i", placed, off, dest + q["addend"] - (a+off))
    target = I.body(a)
    print("result", hex(a), R.digest(placed), dict(counts), len(fields), len(placed))
    assert len(fields) == 104 and placed == target
    for q, *_ in fields:
        bad = placed.copy()
        bad[q["offset"]] ^= 1
        assert bad != target
    print("all 104 individual bit changes rejected")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
    instance(Path(sys.argv[1]))
