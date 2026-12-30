"""RE-005 #3912. Action drop with inline global vote cleanup."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))
DROP = 0x3d0ac90
SIZE = 4946


def is_drop(s):
    return 'drop_in_place' in s and '..Action$GT$17' in s


def collect(root, oracle, key):
    objects = {}
    for path in sorted(root.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for s, b, f in R.read_object(path)[0]:
            objects.setdefault(s, []).append((path, b, f))

    control = []
    for folder in (oracle, key):
        (_, b, fields), = [r for r in R.read_objects(folder) if is_drop(r[0])]
        assert fields[0][1][0] == 'table'
        control.append([len(b), R.digest(b), fields[0][1][1][19], fields[0][1][1][67]])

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
        edges[str(q['offset'])] = row
    return dict(R.pack(records), control=control, cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(),
                edges=edges, result=R.compare(blob, image.body(DROP), records[0]['relocations'])), blob


def check(doc, blob):
    rec, = R.unpack(doc)
    assert R.digest(R.NODE.read_bytes()) == doc["target_sha256"] == R.SHA
    assert rec["start"] == DROP and len(blob) == SIZE and "..Action$GT$" in rec["symbol"]
    print(R.SHA, hex(DROP), hex(DROP+SIZE), R.measure(image, [rec], blob))
    fr = frames.get(DROP)
    assert fr["fde"] == 0x1257b40 and fr["size"] == SIZE and len(doc["lsda"]) == 536
    assert U.compare(fr, frames.read, *(bytes.fromhex(doc[k]) for k in ("cie", "cfi", "lsda"))) == 0
    print('unwind agrees', hex(fr['fde']), 'LSDA', len(doc['lsda']) // 2)
    callers = [(0x39b8f20, 0x39ba2d4), (0x39b8f20, 0x39ba2f6)]
    for start, site in callers:
        assert start <= site < image.ends[start]-4 and image.at(site, 1) in (b"\xe8", b"\xe9")
        assert image.operand(site, 1) == DROP
        print("edge", hex(start), hex(site), hex(DROP))
    rel, t = rec['relocations'], image.body(DROP)
    assert R.compare(blob, t, rel) == doc['result']
    assert Counter(q['kind'] for q in rel) == {2: 4, 4: 71, 9: 74}
    tables = []
    for q, (k, v) in zip(rel, rec["refers"], strict=True):
        assert q['width'] == 4
        if k == "table":
            base, count, remaining = [(0x7b8d5c,90,228), (0x7b8ec4,17,138),
                                      (0x7b8f08,11,121), (0x7b8f34,110,110)][len(tables)]
            assert image.operand(DROP, q['offset']) == base
            assert q["addend"] == base - 0x7b8d5c - 4
            assert len(v) == remaining and all(0 <= p < SIZE for p in v[:count])
            assert not R.refers(image, DROP, q["offset"], (k, v[::-1]))
            tables.append(v[:count])
            print("table", hex(base), q['offset'], v[:count])
        else:
            assert q["addend"] == -4 and k == "symbol"
    table, hip, spot, vote = tables
    assert table[67] == 350 and hip[:2] == [380, 380]
    assert image.operand(DROP, 385) == image.operand(DROP, 3823) == 0x3d10280
    assert image.operand(DROP, 2978) == 0x3d0f7d0
    assert image.operand(DROP, vote[10]+5) == DROP+0x887
    for j in [10, 80, 89]:
        print("vote slot", j, vote[j], t[vote[j]:vote[j]+22].hex())
    assert [r[0] for r in doc["control"]] == [4941, 4962]
    for row in doc["control"]:
        print("control", row)
        assert row[0] != SIZE
    totals = Counter()
    for q, (k, name) in zip(rel[1:], rec['refers'][1:], strict=True):
        p = q['offset']
        d = image.operand(DROP, p)
        if k == 'table':
            continue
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
            edge = doc['edges'][str(p)]
            x, y = bytes.fromhex(edge['body']), image.body(d)
            assert edge['name'] == name and edge['target'] == R.digest(y)
            gap = None if len(x) != len(y) else len(R.compare(x, y, edge['fields'])['non_relocation_difference_offsets'])
            totals['extent gap' if gap is None else 'fixed gap' if gap else 'qualified'] += 1
            print(p, hex(d), len(x), len(y), 'fixed differences', gap)
    print(dict(totals))
    assert totals == {"GOT": 74, "qualified": 56, "fixed gap": 4, "extent gap": 2, "PLT": 9}
    assert "Hip3StarOperation" in doc["edges"]["2978"]["name"]
    assert "RegisterAssetRequest2" in doc["edges"]["3823"]["name"]
    assert "RegisterAssetRequest" in doc["edges"]["385"]["name"]
    assert not U.same_text(blob[:-1], bytes(SIZE), t)
    for off in (0, table[12], table[16], table[67], vote[10], vote[80], vote[89], 2977, SIZE-6):
        bad = bytearray(blob)
        bad[off] ^= 1
        assert not R.compare(bad, t, rel)["relocation_qualified"]
    altered = bytearray(blob)
    altered[2978] ^= 1
    assert R.compare(altered, t, rel)["relocation_qualified"]
    print("extent, dispatch, cleanup and corruption controls passed")


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-inline-global-vote-drop-"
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
