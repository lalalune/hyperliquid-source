"""RE-005 #3912. Action drop with outlined payloads."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))
DROP = 0x36db930
SIZE = 1624


def is_drop(s):
    return 'drop_in_place' in s and '..Action$GT$17' in s


def collect(root, tree, profile):
    objects = {}
    for path in sorted(root.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for s, b, f in R.read_object(path)[0]:
            objects.setdefault(s, []).append((path, b, f))

    control = []
    for folder in (tree, profile):
        (_, b, fields), = [r for r in R.read_objects(folder) if is_drop(r[0])]
        assert fields[0][1][0] == 'table'
        control.append([len(b), R.digest(b), fields[0][1][1][12], fields[0][1][1][16]])

    name, = [s for s in objects if is_drop(s)]
    (unit, b, fields), = objects[name]
    (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(unit.read_bytes()), {SIZE})
                                   if r[0] == name]
    assert raw == b
    records, blob = R.records(image, {DROP: ((name, b, fields), 'literals')}, b'')
    edges = {}
    for q, (kind, v) in fields:
        if q["kind"] != 4 or v == "_Unwind_Resume":
            continue
        d = image.operand(DROP, q["offset"])
        (_, x, ops), = [row for row in objects[v] if row[0] == unit] or objects[v]
        row = dict(name=R.short(v), body=x.hex(), fields=[r for r, _ in ops], target=R.digest(image.body(d)))
        assert edges.setdefault(hex(d), row) == row
    return dict(R.pack(records), control=control, cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(),
                edges=edges, result=R.compare(blob, image.body(DROP), records[0]['relocations'])), blob


def check(doc, blob):
    rec, = R.unpack(doc)
    assert R.digest(R.NODE.read_bytes()) == doc["target_sha256"] == R.SHA
    assert rec["start"] == DROP and len(blob) == SIZE and "..Action$GT$" in rec["symbol"]
    print(R.SHA, hex(DROP), hex(DROP+SIZE), R.measure(image, [rec], blob))
    fr = frames.get(DROP)
    assert fr["fde"] == 0x11f4084 and fr["size"] == SIZE and len(doc["lsda"]) == 112
    assert U.compare(fr, frames.read, *(bytes.fromhex(doc[k]) for k in ("cie", "cfi", "lsda"))) == 0
    print('unwind agrees', hex(fr['fde']), 'LSDA', len(doc['lsda']) // 2)
    callers = [(0x36abb10, 0x36ac1b0), (DROP, 0x36dbe51), (0x36dc900, 0x36dc92a)]
    for start, site in callers:
        assert start <= site < image.ends[start]-4 and image.at(site, 1) in (b"\xe8", b"\xe9")
        assert image.operand(site, 1) == DROP
        print("edge", hex(start), hex(site), hex(DROP))
    rel, t = rec['relocations'], image.body(DROP)
    assert R.compare(blob, t, rel) == doc['result']
    assert Counter(q['kind'] for q in rel) == {2: 1, 4: 20, 9: 19}
    assert all(q['addend'] == -4 and q['width'] == 4 for q in rel)
    assert rel[0]['offset'] == 47 and image.operand(DROP, 47) == 0x79bd44
    table = rec['refers'][0][1]
    assert len(table) == 90 and all(0 <= p < SIZE for p in table)
    assert t[31:37].hex() == "4883f8590f87"
    assert [table[i] for i in (12, 16, 67)] == [296, 1117, 871]
    assert not R.refers(image, DROP, 47, ("table", table[::-1]))
    print("table", table)
    for row, length in zip(doc["control"], (1533, 1656), strict=True):
        assert row[0] == length and length != SIZE
        print("control", row)
    assert image.operand(DROP, 888) == 0x36dd220
    assert image.operand(DROP, 1399) == 0x39094e0
    assert image.operand(DROP, 1428) == image.operand(DROP, 1606) == 0x3930d60
    totals = Counter()
    for q, (k, name) in zip(rel[1:], rec['refers'][1:], strict=True):
        p = q['offset']
        d = image.operand(DROP, p)
        assert k == 'symbol'
        if q['kind'] == 9:
            if name == '_rjem_sdallocx':
                assert d == 0x64df4a0 and image.pointers[d] == 0x635de30
            else:
                assert 'panic_in_cleanup' in name and d == 0x64df4c0 and image.pointers[d] == 0x1680cab
            totals['GOT'] += 1
        elif name == '_Unwind_Resume':
            assert d == 0x63f0a50
            totals['PLT'] += 1
        else:
            edge = doc['edges'][hex(d)]
            x, y = bytes.fromhex(edge['body']), image.body(d)
            assert edge['name'] == name and edge['target'] == R.digest(y)
            gap = None if len(x) != len(y) else len(R.compare(x, y, edge['fields'])['non_relocation_difference_offsets'])
            totals['extent gap' if gap is None else 'fixed gap' if gap else 'qualified'] += 1
            print(p, hex(d), len(x), len(y), 'fixed differences', gap)
    print(dict(totals))
    assert totals == {"GOT": 19, "fixed gap": 4, "qualified": 8, "extent gap": 5, "PLT": 3}
    assert "Hip3DeployAction" in doc["edges"]["0x36dd220"]["name"]
    assert not U.same_text(blob[:-1], bytes(SIZE), t)
    for off in (0, table[12], table[16], table[67], 887, 1398, 1605, SIZE-6):
        bad = bytearray(blob)
        bad[off] ^= 1
        assert not R.compare(bad, t, rel)["relocation_qualified"]
    altered = bytearray(blob)
    altered[888] ^= 1
    assert R.compare(altered, t, rel)["relocation_qualified"]
    print("extent, dispatch, cleanup and corruption controls passed")


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-action-drop-"
    readers = R.unpack(doc)
    assert R.register(image, readers) == (1, SIZE)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, nargs=3)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(*args.build)
        check(doc, blob)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(doc, data.read_bytes())
    if args.register:
        register(doc)
