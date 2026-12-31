"""RE-005 #3912. Attribute the node #115 Hip3 drop reached from the recursive Action."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image = (shared[k] for k in ("R", "U", "OBJ", "frames", "image"))
WINDOW_PREFIX = "node115-aw-action-hip3-drop-"
DROP, BOX, PROXY = 0x21d9490, 0x21dae40, 0x21da710
SIZE = 2753


def read_callers(symbol):
    source = PACKETS / "RE-010-alt-action-deserializers"
    blob = (source / "bodies.bin").read_bytes()
    data = json.loads((source / "comparison.json").read_text())
    assert data["target_sha256"] == R.SHA
    hits = {}
    for row in R.unpack(data):
        a = row["start"]
        if not 0x2100000 <= a < 0x21c0000:
            continue
        sites = []
        for field, ref in zip(row["relocations"], row["refers"], strict=True):
            if ref != ["symbol", symbol]:
                continue
            off = field["offset"]
            assert field["kind"] == 4 and image.at(a+off-1, 1) == b"\xe8"
            assert image.operand(a, off) == DROP
            sites.append(hex(a+off-1))
        if sites:
            body = image.body(a)
            off = row["source_offset"]
            src = blob[off:off+len(body)]
            assert R.digest(src) == row["source_body_sha256"]
            assert R.compare(src, body, row["relocations"])["relocation_qualified"]
            hits[hex(a)] = sites
    assert len(hits) == 18 and all(len(sites) == 4 for sites in hits.values())
    return hits


def boxed_route():
    b = image.body(BOX)
    assert len(b) == 1582 and b[9:38].hex() == "488b1f488b0b4881e986000000b814000000480f43c148ffc84883f859"
    assert image.operand(BOX, 40) == 0x21db3e1
    assert b[44:47].hex() == "488d0d" and b[51:60].hex() == "486304814801c8ffe0"
    table = image.operand(BOX, 47)
    assert table == 0x5e4dfc
    slots = [table+i for i in struct.unpack("<90i", image.at(table, 360))]
    assert len(set(slots)) == 32 and all(BOX <= p < BOX+len(b) for p in slots)
    assert slots[67] == 0x21db1b0 and slots.count(slots[67]) == 1
    assert b[880:885].hex() == "488d7b08e8" and image.operand(BOX, 885) == DROP
    assert b[889] == 0xe9 and image.operand(BOX, 890) == 0x21db3e1
    assert image.at(0x21db3e1, 5).hex() == "bef0000000"
    # The two preceding cancellation proofs use 16- and 20-byte vector elements.
    assert slots[2:4] == [0x21db04a, 0x21db161]
    assert image.at(slots[2]+17, 4).hex() == "48c1e604"
    assert image.at(slots[3]+17, 8).hex() == "48c1e002488d3480"
    assert slots[24] == 0x21db17f and image.operand(BOX, slots[24]+5-BOX) == 0x21d9280
    return dict(table=hex(table), slots=list(map(hex, slots)), body_sha256=R.digest(b),
                fde=hex(frames.get(BOX)["fde"]), site=hex(slots[67]+4))


def collect(folder):
    objects = defaultdict(list)
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            for name, raw, fields in R.read_object(path)[0]:
                objects[name].append((path, raw, fields))
    name, = [s for s in objects if "drop_in_place" in s and "hip3_deploy..Hip3DeployAction$GT$17" in s]
    (unit, body, fields), = objects[name]
    assert len(body) == SIZE
    (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(unit.read_bytes()), {SIZE})
                                    if r[0] == name]
    assert raw == body
    records, blob = R.records(image, {DROP: ((name, body, fields), "literals")}, b"")
    rec, = records
    edges = {}
    for q, (kind, v) in fields:
        if q["kind"] != 4 or v == "_Unwind_Resume":
            continue
        dest = image.operand(DROP, q["offset"])
        (_, x, ops), = [r for r in objects[v] if r[0] == unit] or objects[v]
        row = dict(name=R.short(v), body=x.hex(), rel=[f for f, _ in ops], target=R.digest(image.body(dest)))
        if dest == PROXY:
            row["table"] = ops[0][1][1]
        assert edges.setdefault(hex(dest), row) == row
    parents = []
    for sym, rows in objects.items():
        if "drop_in_place" not in sym or "..Action$GT$17" not in sym:
            continue
        for _, x, ops in rows:
            for q, ref in ops:
                if ref != ("symbol", name):
                    continue
                (t, slots), = [(f, val) for f, (k, val) in ops if k == "table" and len(val) == 90]
                assert q["kind"] == 4 and q["offset"] == slots[67]+10
                parents.append(dict(symbol=R.short(sym), body=x.hex(), slots=slots, table=t, call=q))
    parent, = parents
    (boxed, box_body, ops), = [(R.short(sym), x, ops) for sym, items in objects.items()
                          if "drop_in_place" in sym and "boxed..Box$LT$node115_alt_trading_action_deserialize..Action$GT$$GT$17" in sym
                          for _, x, ops in items]
    assert not any(k == "symbol" and value == name for _, (k, value) in ops)
    negative = dict(symbol=boxed, size=len(box_body), sha256=R.digest(box_body),
                    tables=[len(v) for _, (k, v) in ops if k == "table"])
    rec.update(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), edges=edges, parent=parent,
               target_body_sha256=R.digest(image.body(DROP)), readers=read_callers(rec["symbol"]),
               boxed=boxed_route(), negative=negative, comparison=R.compare(body, image.body(DROP), rec["relocations"]))
    return blob, dict(target_sha256=R.SHA, records=records)


def verify(blob, doc):
    assert R.digest(R.NODE.read_bytes()) == doc["target_sha256"] == R.SHA
    rec, = doc["records"]
    target = image.body(DROP)
    assert rec["start"] == DROP and rec["end"] == DROP+SIZE
    assert R.digest(target) == rec["target_body_sha256"] and len(blob) == SIZE
    print(R.SHA, hex(DROP), hex(DROP+SIZE), R.measure(image, [rec], blob))
    f = frames.get(DROP)
    assert f["fde"] == 0x10dc1ec and f["size"] == SIZE and len(rec["lsda"]) == 232
    assert U.compare(f, frames.read, *(bytes.fromhex(rec[k]) for k in ("cie", "cfi", "lsda"))) == 0
    assert rec["readers"] == read_callers(rec["symbol"]) and rec["boxed"] == boxed_route()
    assert rec["negative"]["size"] == 4358 and rec["negative"]["tables"][0] == 228
    print("Box control", rec["negative"])
    p = rec["parent"]
    x, off = bytes.fromhex(p["body"]), p["slots"][67]
    assert len(x) == 1482 and len(p["slots"]) == 90 and p["table"]["offset"] == 40
    assert x[8:32].hex() == "4881e986000000b814000000480f43c148ffc84883f8590f"
    assert off == 828 and x[off:off+10].hex() == "4883c7085b415e415fe9"
    assert p["call"]["offset"] == off+10 and p["call"]["kind"] == 4
    print("72 checked reader calls, boxed tag 68 at 0x21db1b4, compiled unboxed tail operand", off+10)
    rel = rec["relocations"]
    assert R.compare(blob, target, rel) == rec["comparison"]
    assert Counter(q["kind"] for q in rel) == {2: 1, 4: 23, 9: 35}
    assert all(q["width"] == 4 and q["addend"] == -4 for q in rel)
    assert image.operand(DROP, 33) == 0x5e4b8c and image.operand(DROP, 26) == DROP+789
    table = rec["refers"][0][1]
    assert len(table) == 17 and all(0 <= i < SIZE for i in table)
    assert R.refers(image, DROP, 33, ("table", table))
    for i in range(17):
        bad = table.copy()
        bad[i] ^= 1
        assert not R.refers(image, DROP, 33, ("table", bad))
    print("CIE, CFI and 116 LSDA bytes agree, table", table)
    counts = Counter()
    for q, (kind, name) in zip(rel[1:], rec["refers"][1:], strict=True):
        assert kind == "symbol"
        k = q["offset"]
        d = image.operand(DROP, k)
        if q["kind"] == 9:
            if name == "_rjem_sdallocx":
                assert d == 0x64df4a0 and image.pointers[d] == 0x635de30
            else:
                assert "panic_in_cleanup" in name and d == 0x64df4c0 and image.pointers[d] == 0x1680cab
            counts["GOT"] += 1
        elif name == "_Unwind_Resume":
            assert d == 0x63f0a50
            counts["resume"] += 1
        else:
            edge = rec["edges"][hex(d)]
            x, y = bytes.fromhex(edge["body"]), image.body(d)
            assert edge["name"] == name and edge["target"] == R.digest(y)
            gap = None if len(x) != len(y) else len(R.compare(x, y, edge["rel"])["non_relocation_difference_offsets"])
            counts["size" if gap is None else "fixed" if gap else "qualified"] += 1
            print(k, hex(d), len(x), len(y), "fixed differences", gap)
            if k == 1462:
                assert d == PROXY and "Hip3StarProxyOperation" in name and gap == 0
                assert edge["table"] == [57, 57, 57, 65, 153, 84]
                assert R.refers(image, d, 44, ("table", edge["table"]))
                assert image.operand(d, 107) == image.operand(d, 186) == 0x64df4a0
    print(dict(counts))
    assert counts == {"GOT": 35, "resume": 3, "fixed": 5, "qualified": 11, "size": 4}
    twins = {a: image.operand(a, 1462) for a, e in image.ends.items()
             if e-a == SIZE and R.compare(blob, image.body(a), rel)["relocation_qualified"]}
    assert twins == {DROP: PROXY, 0x36dd220: 0x36ded40, 0x3b62c50: 0x3b63e90, 0x57aae40: 0x57ac0c0}
    print("proxy edges", {hex(k): hex(v) for k, v in twins.items()})
    swapped = bytearray(target)
    swapped[1462:1466] = struct.pack("<i", twins[0x3b62c50]-DROP-1466)
    assert R.compare(blob, swapped, rel)["relocation_qualified"]
    assert DROP+1466+struct.unpack_from("<i", swapped, 1462)[0] != PROXY
    for i in (0, table[7], table[9], 1461, SIZE-6):
        changed = bytearray(target)
        changed[i] ^= 1
        assert not R.compare(blob, changed, rel)["relocation_qualified"]
    assert not U.same_text(blob[:-1], bytes(SIZE), target)
    print("17 table mutations, wrong proxy binding, fixed flips and truncation rejected")


def build_delta(records, bodies_sha, census_sha):
    r, = records
    path = HERE.relative_to(R.ROOT).as_posix()
    data, evidence = path + "/bodies.bin", path + "/census.json"
    assert r["start"] == DROP and r["comparison"]["relocation_qualified"]
    w = dict(id=WINDOW_PREFIX + "21d9490", label="Hip3DeployAction drop via recursive Action tag 68 (0x21d9490)",
             target="node115", component="action-wire", start=DROP, end=DROP+SIZE,
             target_body_sha256=r["target_body_sha256"], evidence=evidence,
             source=dict(path=data, encoding="binary", offset=0, body_sha256=r["source_body_sha256"]),
             source_kind="first-party Rust drop glue, independently rebuilt proxy model, shared body with 0x3b62c50",
             boundary_basis="Complete node #115 .text FDE, CIE, CFI, LSDA and 17 table entries checked. 72 reader sites and recursive Action slot 68, distinct +1462 proxy destination. Helper gaps in census.",
             relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    body, meta = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = collect(a)
        assert (blob, doc) == collect(b)
        if args.write:
            body.write_bytes(blob)
            meta.write_text(json.dumps(doc, indent=1, sort_keys=True)+"\n")
        assert (blob, doc) == (body.read_bytes(), json.loads(meta.read_text()))
    verify(body.read_bytes(), json.loads(meta.read_text()))
