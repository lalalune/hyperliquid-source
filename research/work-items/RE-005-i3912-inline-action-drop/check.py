"""RE-005 #3912. Action drops with inline Hip3 cleanup."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))
# length, FDE, callers, tables (in object field order), request and Star drops
CASES = {
    0x30277e0: (4314, 0x11cd9dc, [(0x2f98810, 0x2f98c85), (0x3003950, 0x300397c)],
                [0x6594a0, 0x65964c, 0x659608], 0x302d870, 0x302cb40),
    0x3d58190: (4295, 0x125c9a0, [(0x3d65210, 0x3d65250), (0x3d65210, 0x3d6529f)],
                [0x7bce10, 0x7bcfbc, 0x7bcf78], 0x3d55ab0, 0x3d59fe0),
}
HELD = 0x3f3a380


def objects(folder):
    all_rows = {}
    for path in sorted(folder.glob('*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for s, b, fields in R.read_object(path)[0]:
            all_rows.setdefault(s, []).append((path, b, fields))
    name, = [s for s in all_rows if 'drop_in_place' in s and '..Action$GT$17' in s]
    (unit, b, fields), = all_rows[name]
    return (name, b, fields), unit, all_rows


def collect(plain, decimal, shared_control):
    accepted, details = {}, {}
    for a, folder in zip(CASES, (plain, decimal), strict=True):
        item, unit, funcs = objects(folder)
        name, b, fields = item
        accepted[a] = item, 'literals'
        (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(unit.read_bytes()), {len(b)})
                                       if r[0] == name]
        assert raw == b
        edges = {}
        for q, (k, v) in fields:
            if q['kind'] != 4 or v == '_Unwind_Resume':
                continue
            d = image.operand(a, q['offset'])
            (_, x, ops), = [r for r in funcs[v] if r[0] == unit] or funcs[v]
            edge = dict(name=R.short(v), body=x.hex(), fields=[r for r, _ in ops], target=R.digest(image.body(d)))
            edges[str(q['offset'])] = edge
        details[hex(a)] = dict(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), edges=edges,
                               result=R.compare(b, image.body(a), [q for q, _ in fields]))
    records, blob = R.records(image, accepted, b'')
    (_, b, fields), _, _ = objects(shared_control)
    t = [v[:3] for _, (k, v) in fields if k == 'table'][-1]
    assert not any('RegisterAssetRequest2' in str(v) for _, (_, v) in fields)
    return dict(R.pack(records), details=details, control=[len(b), R.digest(b), t]), blob


def check(doc, blob):
    rows = R.unpack(doc)
    assert doc['target_sha256'] == R.SHA and [r['start'] for r in rows] == list(CASES)
    assert len(blob) == 8609 and not R.reused(rows)
    print(R.SHA, R.measure(image, rows, blob))
    length, digest, slots = doc['control']
    assert length == 4264 and slots[:2] == [1196, 1196]
    print('shared cleanup control', length, digest, slots)
    for r in rows:
        a = r['start']
        n, fde, callers, tables, request, star = CASES[a]
        row, fr = doc['details'][hex(a)], frames.get(a)
        b = blob[r['source_offset']:][:n]
        target = image.body(a)
        rel = r['relocations']
        assert '..Action$GT$' in r['symbol'] and len(b) == fr['size'] == n and fr['fde'] == fde
        assert len(row['lsda']) == 512
        assert U.compare(fr, frames.read, *(bytes.fromhex(row[k]) for k in ('cie','cfi','lsda'))) == 0
        m = R.compare(b, target, rel)
        assert m == row['result'] and m['relocation_qualified']
        print(hex(a), hex(a+n), 'raw', m['raw_equal_bytes'], 'fixed', m['non_relocation_bytes'],
              'FDE', hex(fde), 'CFI equal, LSDA 256')
        for c, p in callers:
            assert c <= p < image.ends[c]-4 and image.at(p, 1) in (b'\xe8', b'\xe9')
            assert image.operand(p, 1) == a
            print('caller', hex(c), hex(p))
        assert Counter(q['kind'] for q in rel) == {2: 3, 4: 53, 9: 71}
        seen, totals = [], Counter()
        for q, (k, v) in zip(rel, r['refers'], strict=True):
            p = q['offset']
            d = image.operand(a, p)
            assert q['width'] == 4 and q['addend'] == ((-4,424,356)[len(seen)] if q['kind'] == 2 else -4)
            if q['kind'] == 2:
                assert k == 'table' and all(0 <= x < n for x in v[:(90,11,17)[len(seen)]])
                seen.append((d, v))
                assert not R.refers(image, a, p, ('table', v[::-1]))
            elif q['kind'] == 9:
                if v == '_rjem_sdallocx':
                    assert d == 0x64df4a0 and image.pointers[d] == 0x635de30
                else:
                    assert 'panic_in_cleanup' in v and d == 0x64df4c0 and image.pointers[d] == 0x1680cab
            elif v == '_Unwind_Resume':
                assert d == 0x63f0a50
                totals['resume'] += 1
            else:
                e = row['edges'][str(p)]
                x, y = bytes.fromhex(e['body']), image.body(d)
                assert v == e['name'] and R.digest(y) == e['target']
                gap = None if len(x) != len(y) else len(R.compare(x, y, e['fields'])['non_relocation_difference_offsets'])
                totals['extent gap' if gap is None else 'fixed gap' if gap else 'qualified'] += 1
                print(p, hex(d), len(x), len(y), 'fixed differences', gap)
        print('calls', dict(totals))
        assert [d for d,_ in seen] == tables and [len(v) for _,v in seen] == [118, 11, 28]
        assert tables[2] == tables[0]+4*90 and tables[1] == tables[2]+4*17
        hip = seen[2][1]
        assert hip[0] != hip[1] == 2659 and image.operand(a, 2664) == request
        assert image.operand(a, 3016) == star
        assert 'RegisterAssetRequest2' in row['edges']['2664']['name']
        assert 'Hip3StarOperation' in row['edges']['3016']['name']
        print('tables', [hex(d) for d in tables], 'Hip3 slots', hip[:3], 'Star', hex(star))
        assert not U.same_text(b[:-1], bytes(n), target)
        masked = bytearray(b)
        masked[n-1] ^= 1
        assert R.compare(masked, target, rel)["relocation_qualified"]
        for p in (0, seen[0][1][12], seen[0][1][67], hip[0], hip[1], 3015, n-6):
            bad = bytearray(b)
            bad[p] ^= 1
            assert not R.compare(bad, target, rel)['relocation_qualified']
    # A fixed-byte match with different vote and outcome callees cannot reuse the second object.
    other = dict(rows[1], start=HELD, end=HELD+4295)
    assert R.compare(b, image.body(HELD), rel)['relocation_qualified']
    assert R.other_callees([rows[1], other]) == {HELD}
    for p in (503, 1301):
        d, peer = image.operand(a, p), image.operand(HELD, p)
        assert len(image.body(d)) != len(image.body(peer))
        print('withheld', hex(HELD), p, hex(d), len(image.body(d)), hex(peer), len(image.body(peer)))
    print('caller, table, unwind, extent and mutation controls passed')


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-inline-action-drop-"
    readers = R.unpack(doc)
    assert R.register(image, readers) == (2, 8609)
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
