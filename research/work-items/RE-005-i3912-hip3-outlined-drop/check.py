"""RE-005 #3912. Check the outlined Hip3DeployAction drop and all changed edges."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))
DROP = 0x36dd220
PEER = 0x3b62c50
PRIOR = PACKETS / "RE-005-i3912-hip3-prices-drop"
SIZE = 2753


def is_drop(s):
    return 'drop_in_place' in s and 'hip3_deploy..Hip3DeployAction$GT$17' in s


def collect(root):
    objects = {}
    for path in sorted(root.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for s, b, f in R.read_object(path)[0]:
            objects.setdefault(s, []).append((path, b, f))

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
        row = dict(name=R.short(v), body=x.hex(), fields=[r for r, _ in ops],
                   refers=[[k, R.short(n) if k == 'symbol' else n] for _, (k,n) in ops],
                   target=R.digest(image.body(d)))
        assert edges.setdefault(hex(d), row) == row
    return dict(R.pack(records), cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(),
                edges=edges, result=R.compare(blob, image.body(DROP), records[0]['relocations'])), blob


def check(doc, blob):
    rec, = R.unpack(doc)
    assert doc['target_sha256'] == R.SHA and rec['start'] == DROP and len(blob) == SIZE
    old, = R.unpack(json.loads((PRIOR/'comparison.json').read_text(encoding="utf-8")))
    assert old['start'] == PEER and blob == (PRIOR/'bodies.bin').read_bytes()
    assert rec['relocations'] == old['relocations'] and rec['symbol'] == old['symbol']
    assert not R.other_callees([old, rec])
    print(R.SHA, hex(DROP), hex(DROP+SIZE), R.measure(image, [rec], blob))
    fr = frames.get(DROP)
    assert fr["fde"] == 0x11f4460 and fr["size"] == SIZE and len(doc["lsda"]) == 232
    assert U.compare(fr, frames.read, *(bytes.fromhex(doc[k]) for k in ("cie", "cfi", "lsda"))) == 0
    print("unwind agrees", hex(fr["fde"]), "LSDA", len(doc["lsda"]) // 2)
    # Same slot as the inlined Hip3DeployAction arms of the Star packet.
    caller = 0x36db930
    assert len(image.body(caller)) == 1624
    assert image.at(caller+31, 6).hex() == "4883f8590f87"
    assert image.operand(caller, 47) == 0x79bd44
    assert image.at(caller+51, 9).hex() == "486304814801c8ffe0"
    import struct
    pc = 0x79bd44 + struct.unpack("<i", image.at(0x79bd44+4*67, 4))[0]
    assert pc == 0x36dbc97 and image.at(pc, 17).hex() == "4883c3084889df4883c4605b415e415fe9"
    assert image.operand(pc, 17) == DROP
    print("Action slot 67", hex(pc), "E9", hex(pc+16), "to", hex(DROP))

    rel, t = rec['relocations'], image.body(DROP)
    assert R.compare(blob, t, rel) == doc['result']
    assert Counter(q['kind'] for q in rel) == {2: 1, 4: 23, 9: 35}
    assert all(q['addend'] == -4 and q['width'] == 4 for q in rel)
    assert rel[0]['offset'] == 33 and image.operand(DROP, 33) == 0x79bf20
    table = rec['refers'][0][1]
    assert len(table) == 17 and all(0 <= p < SIZE for p in table)
    assert t[20:26].hex() == '4883f8100f87' and image.operand(DROP, 26) == DROP+789
    assert not R.refers(image, DROP, 33, ('table', table[::-1]))
    print('table', table)
    changed = {q['offset'] for q in rel if image.operand(DROP,q['offset']) != image.operand(PEER,q['offset'])}
    assert changed == {33, 1462, 2626, 2735}
    assert [image.operand(DROP, p) for p in sorted(changed)] == [0x79bf20,0x36ded40,0x36d9dd0,0x36d7eb0]
    assert image.operand(DROP, 1055) == image.operand(DROP, 855) == DROP+1272
    assert image.operand(DROP, 1290) == 0x3931430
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
            if p in changed:
                assert gap == 0 and all(R.refers(image, d, f['offset'], what) is not False
                                        for f, what in zip(edge['fields'], edge['refers'], strict=True))
                print("changed call", p, hex(image.operand(PEER,p)), "->", hex(d), name)
            totals['extent gap' if gap is None else 'fixed gap' if gap else 'qualified'] += 1
            print(p, hex(d), len(x), len(y), 'fixed differences', gap)
    assert totals == {"GOT": 35, "PLT": 3, "fixed gap": 5, "qualified": 11, "extent gap": 4}
    print(dict(totals))
    twins = sorted(a for a, e in image.ends.items() if e-a == SIZE and
                   R.compare(blob, image.body(a), rel)['relocation_qualified'])
    assert twins == [0x21d9490, DROP, PEER, 0x57aae40]
    assert len({image.operand(a, 1462) for a in twins}) == 4
    print('proxy destinations', [(hex(a), hex(image.operand(a, 1462))) for a in twins])
    assert not U.same_text(blob[:-1], bytes(SIZE), t)
    for off in (0, table[7], table[9], 1054, 1289, SIZE-6):
        bad = bytearray(blob)
        bad[off] ^= 1
        assert not R.compare(bad, t, rel)['relocation_qualified']
    altered = bytearray(blob)
    altered[1462] ^= 1
    assert R.compare(altered, t, rel)['relocation_qualified']
    print('extent, dispatch, cleanup and corruption controls passed')


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-hip3-outlined-drop-"
    readers = R.unpack(doc)
    assert R.register(image, readers) == (1, SIZE)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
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
