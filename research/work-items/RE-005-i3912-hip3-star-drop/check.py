"""RE-005 #3912. Verify the Hip3StarOperation tail calls in Action drop glue."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))
import struct

SIZE = 290
# FDE, Action caller, first table operand, tail jump
SITES = {
    0x26b2ba0: (0x112eb10, 0x26aede0, 49, 0x26af9d5),
    0x27814c0: (0x113aec0, 0x277eab0, 49, 0x277f6a5),
    0x2abb030: (0x1178bd0, 0x2ab23d0, 52, 0x2ab3008),
    0x2dfdb10: (0x11b086c, 0x2df7e50, 49, 0x2df8a51),
    0x302cb40: (0x11ce598, 0x30277e0, 51, 0x30283a7),
    0x3d0f7d0: (0x1258718, 0x3d0ac90, 54, 0x3d0b831),
    0x3d59fe0: (0x125cd90, 0x3d58190, 51, 0x3d58d57),
    0x3d92530: (0x1267418, 0x3d8e910, 51, 0x3d8f5ad),
    0x3f3f800: (0x127c530, 0x3f3a380, 51, 0x3f3af47),
}


def destination(b, p):
    return p + 4 + struct.unpack_from('<i', b, p)[0]


def collect(root):
    objects = {}
    for path in sorted(root.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for s, b, fields in R.read_object(path)[0]:
            objects.setdefault(s, []).append((path, b, fields))

    name, = [s for s in objects if 'drop_in_place' in s and '..Hip3StarOperation$GT$17' in s]
    rows = objects[name]
    assert sorted(len(b) for _, b, _ in rows) == [141, SIZE, SIZE]
    (control,) = [b for _, b, _ in rows if len(b) == 141]
    parents = []
    copies = []
    for unit, b, fields in rows:
        if len(b) != SIZE:
            continue
        # A second local definition with this name in a different object
        # cannot resolve the enclosing Action's relocation.
        (parent, x, refs), = [(s, body, f) for s in objects if '..Action$GT$17' in s and 'drop_in_place' in s
                             for path, body, f in objects[s] if path == unit and len(body) > 4000]
        table, = [v for q, (k, v) in refs if k == 'table' and q['offset'] == 50]
        ip = table[67]
        assert x[ip:ip+10].hex() == '0fb643084883f8100f87'
        start = destination(x, ip+10)
        tail, = [q['offset']-1 for q, (k, v) in refs if q['kind'] == 4 and v == name]
        assert tail-start == 43 and x[tail] == 0xe9
        assert any(q['offset'] == start+23 and v == '_rjem_sdallocx' for q, (_, v) in refs)
        parents.append(dict(symbol=parent, digest=R.digest(x), length=len(x), arm=ip, branch=start,
                            tail=tail, block=x[start:tail+1].hex()))
        (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(unit.read_bytes()), {SIZE})
                                       if r[0] == name]
        assert raw == b
        copies.append((b, fields, cie, cfi, lsda))
    assert copies[0] == copies[1]
    b, fields, cie, cfi, lsda = copies[0]
    records, blob = R.records(image, {a: ((name, b, fields), 'literals') for a in SITES}, b'')
    helpers = {}
    for q, (k, v) in fields:
        if q['offset'] in (46, 121):
            (_, y, refs), = objects[v]
            helpers[str(q['offset'])] = dict(symbol=R.short(v), body=y.hex(), fields=[r for r, _ in refs])
    results = {hex(a): R.compare(b, image.body(a), records[0]['relocations']) for a in SITES}
    return dict(R.pack(records), parents=parents, control=[len(control), R.digest(control)],
                cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), helpers=helpers, results=results), blob


def caller(a, block):
    _, c, pos, tail = SITES[a]
    x = image.body(c)
    assert x[pos-3:pos] in (bytes.fromhex('488d0d'), bytes.fromhex('488d15'))
    assert x[pos-16:pos-12] in (bytes.fromhex('4883f859'), bytes.fromhex('4883f959'))
    assert x[pos+4:pos+13].hex() in ('486304814801c8ffe0', '48630c8a4801d1ffe1')
    table = image.operand(c, pos)
    ip = table + struct.unpack('<i', image.at(table+4*67, 4))[0]
    assert image.at(ip, 10).hex() == '0fb643084883f8100f87'
    start = image.operand(ip, 10)
    assert c < ip < start < tail < image.ends[c]-4
    assert image.at(start, 23) == block[:23] and image.operand(start, 23) == 0x64df4a0
    assert image.at(start+27, 7) == block[27:34] == bytes.fromhex('4883c3104889df')
    assert image.at(start+34, tail-start-34).hex() in ('4883c4685b415c415e415f', '4883c4605b415c415d415e415f')
    assert image.at(tail, 1) == b'\xe9' and image.operand(tail, 1) == a
    print('caller', hex(c), hex(table), hex(ip), hex(start), hex(tail), '->', hex(a))


def check(doc, blob):
    rows = R.unpack(doc)
    assert doc['target_sha256'] == R.SHA and [r['start'] for r in rows] == list(SITES)
    assert len(blob) == SIZE and len(R.reused(rows)) == 8 and not R.other_callees(rows)
    print(R.SHA, R.measure(image, rows, blob))
    assert sorted(p['length'] for p in doc['parents']) == [4757, 4853]
    blocks = {p['block'] for p in doc['parents']}
    block, = map(bytes.fromhex, blocks)
    print(doc['parents'], 'other local drop', doc['control'])
    assert doc['control'][0] == 141 and len(bytes.fromhex(doc['lsda'])) == 20
    directory = PACKETS / 'RE-002-node115-collections-monomorph-census'
    census = json.loads((directory / 'census.json').read_text(encoding="utf-8"))
    assert census['target_sha256'] == R.SHA
    bodies = (directory / 'bodies.bin').read_bytes()
    assert R.digest(bodies) == census['bodies_bin_sha256']
    for r in rows:
        a = r['start']
        caller(a, block)
        fr = frames.get(a)
        assert fr['fde'] == SITES[a][0] and fr['size'] == SIZE
        assert U.compare(fr, frames.read, *(bytes.fromhex(doc[k]) for k in ('cie','cfi','lsda'))) == 0
        rel = r['relocations']
        t = image.body(a)
        m = R.compare(blob, t, rel)
        assert m == doc['results'][hex(a)] and m['relocation_qualified']
        assert [(q['offset'], q['kind']) for q in rel] == [(46,4),(77,2),(121,4),(167,9),(244,9),(278,9),(286,4)]
        assert all(q['width'] == 4 and q['addend'] == -4 for q in rel)
        tree, ring = (0x2471fd0, 0x24fa670) if a < 0x302cb40 else (0x3931430, 0x45913c0)
        jt = image.operand(a, 77)
        assert [image.operand(a, q['offset']) for q in rel] == [tree, jt, ring] + [0x64df4a0]*3 + [0x63f0a50]
        assert image.pointers[0x64df4a0] == 0x635de30
        assert [v for _, v in r['refers'][3:]] == ['_rjem_sdallocx']*3 + ['_Unwind_Resume']
        assert r['refers'][1] == ['table', [248,248,248,90,213,144]]
        assert not R.refers(image, a, 77, ('table', [248,248,248,90,144,213]))
        for i, d in ((0, tree), (2, ring)):
            h = doc['helpers'][str(rel[i]['offset'])]
            assert h['symbol'] == r['refers'][i][1]
            b = bytes.fromhex(h['body'])
            if i == 2:
                assert R.compare(b, image.body(d), h['fields'])['relocation_qualified']
            else:
                assert len(b) == 243 and len(image.body(d)) == 248
                w, = [w for w in census['windows'] if w['start'] == d]
                x = bodies[w['source_body_offset']:][:248]
                assert R.digest(x) == w['source_body_sha256'] and R.short(w['source_symbol']) == h['symbol']
                assert R.compare(x, image.body(d), w['relocations'])['relocation_qualified']
        print(hex(a), 'FDE', hex(fr['fde']), 'raw', m['raw_equal_bytes'], 'fixed', m['non_relocation_bytes'],
              'table', hex(jt), 'ring', hex(ring), 'tree', hex(tree), '243 vs 248, census qualified')
        assert not U.same_text(blob[:-1], bytes(SIZE), t)
        for off in (0, 45, 90, 144, 213, 285):
            bad = bytearray(blob)
            bad[off] ^= 1
            assert not R.compare(bad, t, rel)['relocation_qualified']
    print('unwind, call targets, tables and corruption controls passed')


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-hip3-star-drop-"
    readers = R.unpack(doc)
    assert R.register(image, readers) == (9, 9*SIZE)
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
