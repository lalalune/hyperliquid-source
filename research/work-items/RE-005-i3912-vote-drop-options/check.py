"""RE-005 #3912. Three VoteGlobalAction drops and four rejected peers."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))
# Extent, FDE, table, two direct sites, peers with matching fixed bytes.
CASES = {
    0x36ddf40: (788, 0x11f451c, 0x79bf90,
                [(0x3739a70, 0x3739cd6), (0x3744b40, 0x3744e7d)], [0x26b2250, 0x3f3ee20]),
    0x3b638e0: (811, 0x123c02c, 0x7ae248,
                [(0x3aa8880, 0x3aa8c45), (0x3aa8c90, 0x3aa9055)], []),
    0x3d59cc0: (793, 0x125cc58, 0x7bd06c,
                [(0x3d58190, 0x3d58386), (0x3d646d0, 0x3d6470f)], [0x27811a0, 0x34acdc0]),
}


def extract(root):
    objects = {}
    for path in sorted(root.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for s, b, f in R.read_object(path)[0]:
            objects.setdefault(s, []).append((path, b, f))
    name, = [s for s in objects if 'drop_in_place' in s and '..VoteGlobalAction$GT$17' in s]
    (unit, b, fields), = objects[name]
    return (name, b, fields), unit, objects


def collect(plain, dex, oracle, neither, no_vote, no_decimal):
    accepted, details, controls = {}, {}, []
    for a, root in zip(CASES, (plain, dex, oracle), strict=True):
        fn, unit, objects = extract(root)
        name, b, fields = fn
        (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(unit.read_bytes()), {len(b)})
                                       if r[0] == name]
        assert raw == b
        edges = {}
        for q, (kind, v) in fields:
            if q["kind"] != 4 or v == "_Unwind_Resume":
                continue
            d = image.operand(a, q["offset"])
            (_, x, ops), = [row for row in objects[v] if row[0] == unit] or objects[v]
            edges[str(q["offset"])] = dict(name=R.short(v), body=x.hex(),
                                            fields=[r for r, _ in ops], target=R.digest(image.body(d)))
        accepted[a] = fn, 'literals'
        details[hex(a)] = dict(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), edges=edges,
                               result=R.compare(b, image.body(a), [q for q, _ in fields]))
    rows, blob = R.records(image, accepted, b'')
    for root in (neither, no_vote, no_decimal):
        (_, b, ops), _, _ = extract(root)
        table = ops[0][1][1]
        controls.append([len(b), R.digest(b), table[80], table[94], b[table[94]:table[94]+14].hex()])
    return dict(R.pack(rows), details=details, controls=controls), blob


# Independent post-ThinLTO bodies for gaps in this build. In particular, use
# the original sysroot object and its fields, without peer placement.
OTHER = {
    0x36dc470: 'RE-001-node115-alt-vote-maps',
    0x3b62270: 'RE-001-node115-alt-vote-maps',
    0x3d59260: 'RE-001-node115-alt-vote-maps',
    0x36df470: 'RE-010-alt-trading-state-json-trackers-and-value',
    0x3b642a0: 'RE-008-alt-global-votes',
    0x3930d60: 'RE-002-node115-sysroot-residual-census',
}


def crosscheck(d):
    source = PACKETS / OTHER[d]
    meta = 'records.json' if 'alt-vote-maps' in source.name else 'census.json'
    doc = json.loads((source / meta).read_text(encoding="utf-8"))
    row, = [w for w in doc.get('windows', doc.get('records')) if w['start'] == d]
    t = image.body(d)
    assert row['end'] == image.ends[d] and row['target_body_sha256'] == R.digest(t)
    off = row.get('source_offset', row.get('offset'))
    with (source / 'bodies.bin').open('rb') as f:
        f.seek(off)
        x = f.read(len(t))
    digest = R.digest(x)
    assert digest == row.get('source_body_sha256', row.get('body_sha256'))
    m = R.compare(x, t, row['relocations'])
    assert m['relocation_qualified']
    print('other object', hex(d), source.name, off, digest, 'raw', m['raw_equal_bytes'],
          'fixed', m['non_relocation_bytes'])


def check(doc, blob):
    rows = R.unpack(doc)
    assert R.digest(R.NODE.read_bytes()) == doc['target_sha256'] == R.SHA
    assert [r['start'] for r in rows] == list(CASES)
    assert not R.reused(rows) and len(blob) == 2392
    print(R.SHA, R.measure(image, rows, blob))
    assert [x[0] for x in doc['controls']] == [779, 788, 779]
    assert doc['controls'][1][1] == rows[0]['source_body_sha256']
    assert doc['controls'][0] == doc['controls'][2]
    for mode, control in zip(('neither', 'no-vote', 'no-decimal'), doc['controls'], strict=True):
        print(mode, control)
    gaps = set()
    for r in rows:
        a = r['start']
        n, fde, jt, callers, peers = CASES[a]
        detail = doc['details'][hex(a)]
        off = r['source_offset']
        b, t, fields = blob[off:off+n], image.body(a), r['relocations']
        assert '..vote_global..VoteGlobalAction$GT$' in r['symbol']
        fr = frames.get(a)
        assert fr['fde'] == fde and fr['size'] == n
        assert U.compare(fr, frames.read, *(bytes.fromhex(detail[k]) for k in ('cie','cfi','lsda'))) == 0
        m = R.compare(b, t, fields)
        assert m == detail['result'] and m['relocation_qualified']
        print(hex(a), hex(a+n), 'FDE', hex(fde), 'LSDA bytes', len(detail['lsda'])//2,
              'raw', m['raw_equal_bytes'], 'fixed', m['non_relocation_bytes'])
        for start, site in callers:
            assert start <= site < image.ends[start]-4 and image.at(site, 1) in (b"\xe8", b"\xe9")
            assert image.operand(site, 1) == a
            print('caller', hex(start), hex(site))
        assert Counter(q['kind'] for q in fields) == {2: 1, 4: 24, 9: 7}
        assert all(q['width'] == 4 and q['addend'] == -4 for q in fields)
        kind, table = r['refers'][0]
        assert kind == 'table' and fields[0]['offset'] == 33 and image.operand(a, 33) == jt
        assert len(table) == 110 and all(0 <= v < n for v in table)
        assert len(set(table[64:69])) == 1 and (table[54] != table[64]) == (a == 0x3b638e0)
        assert not R.refers(image, a, 33, ('table', table[::-1]))
        print('table', hex(jt), table)
        for i in [54, 64, 80, 89, 94]:
            print('slot', i, t[table[i]:table[i]+44].hex())
        assert t[table[94]:table[94]+14].hex() == doc['controls'][1][-1]
        assert '488b77304889f048f7d8707b7379' in t[table[80]:table[80]+44].hex()
        # For NEG, OF iff the operand is INT64_MIN and CF iff it is nonzero.
        high = 1 << 63
        caps = (0, 1, high-1, high, high+1, 2*high-1)
        free = [v != high and v != 0 for v in caps]
        signed = [0 < v < high for v in caps]
        assert [hex(v) for v, x, y in zip(caps, free, signed) if x != y] == [
            '0x8000000000000001', '0xffffffffffffffff']
        print('capacity, negation path, signed path', list(zip(map(hex, caps), free, signed)))
        totals = Counter()
        for q, (kind, name) in zip(fields[1:], r['refers'][1:], strict=True):
            assert kind == 'symbol'
            p = q['offset']
            d = image.operand(a, p)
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
                edge = detail['edges'][str(p)]
                x, y = bytes.fromhex(edge['body']), image.body(d)
                assert edge['name'] == name and edge['target'] == R.digest(y)
                gap = None if len(x) != len(y) else len(R.compare(x,y,edge['fields'])['non_relocation_difference_offsets'])
                totals['extent gap' if gap is None else 'fixed gap' if gap else 'qualified'] += 1
                if gap != 0:
                    gaps.add(d)
                print(p, hex(d), len(x), len(y), 'fixed differences', gap)
        print(dict(totals))
        assert totals['qualified'] == (21 if a == 0x3d59cc0 else 20)
        for peer in peers:
            result = R.compare(b, image.body(peer), fields)
            assert result['relocation_qualified'] and R.refers(image, peer, 33, ('table', table))
            assert R.other_callees([r, dict(r, start=peer, end=peer+n)])
            failed = []
            for q, (k, name) in zip(fields[1:], r['refers'][1:], strict=True):
                if q['kind'] == 4 and name != '_Unwind_Resume':
                    p = q['offset']
                    x, y = [image.operand(z, p) for z in (a,peer)]
                    if len(image.body(x)) != len(image.body(y)):
                        failed.append([p, hex(x), len(image.body(x)), hex(y), len(image.body(y))])
            assert failed
            print('held peer', hex(peer), 'raw', result['raw_equal_bytes'], 'extent conflicts', failed)
        assert not U.same_text(b[:-1], bytes(n), t)
        for p in [0, table[64], table[80], table[89], table[94], n-6]:
            bad = bytearray(b)
            bad[p] ^= 1
            assert not R.compare(bad, t, fields)['relocation_qualified']
        changed = bytearray(b)
        changed[33] ^= 1
        assert R.compare(changed, t, fields)['relocation_qualified']
        print('unwind, extent, calls, dispatch, reuse and mutation controls passed')
    assert gaps == set(OTHER)
    for d in sorted(gaps):
        crosscheck(d)


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-vote-drop-options-"
    # RE-001-global-vote-3b638e0 already registered the DEX instance.
    readers = [r for r in R.unpack(doc) if r['start'] != 0x3b638e0]
    assert R.register(image, readers) == (2, 1581)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, nargs=6)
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
