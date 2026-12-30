"""RE-005 #3912. Buffered CreateVaultAction JSON and MessagePack reader."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))



RMP, JSON = 0x3a08700, 0x3a88d40
CASES = {
    RMP: (6834, 0x12317d4, 224, 0x7a74ec, {871: 15, 998: 5, 903: 5, 1154: 5},
          'RE-005-i3912-rmp-action-input', [(0x36b6980, 4507), (0x36bd1f0, 4502)]),
    JSON: (5293, 0x1233cd0, 228, 0x7a9d08, {546: 15, 673: 5, 578: 5, 838: 5},
           'RE-005-i3912-json-action-readers', [(0x36bf4f0, 6171)]),
}
METHODS = {0x646fb08: 0x5c4f180, 0x6491648: 0x5c4f180, 0x6470698: 0x468cdf0,
           0x64710f8: 0x467fb80, 0x6473b80: 0x5c4ef80}
LOCATIONS = {0x6473b50: (1641, 21), 0x6473fa0: (1716, 31)}
EXPECT = b'struct CreateVaultAction with 5 elements'.hex()


def reader(rows, a):
    row, = [r for r in rows if '18deserialize_struct' in r[0] and (len(r[1]) > 6000) == (a == RMP) and
            any(k == 'strings' and EXPECT in v for _, (k, v) in r[2])]
    return row


def collect(folder, deps):
    controls = R.read_objects(deps / 'x86_64-unknown-linux-gnu/release/deps')
    objects = {}
    for path in sorted(folder.glob('*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for s, x, ops in R.read_object(path)[0]:
            objects.setdefault(s, []).append((x, ops, path))
    fs = R.read_objects(folder)

    records, blob, details = [], b'', {}
    for a in CASES:
        child, blob, details[hex(a)] = one(a, controls, objects, fs, folder, blob)
        records.extend(child)
    return dict(R.pack(records), details=details), blob


def one(A, controls, objects, fs, folder, blob):
    N, _, _, _, TABLES, _, _ = CASES[A]
    _, ctrl, old = reader(controls, A)
    assert (len(ctrl), sum('invalid_length' in str(v) for q, (_, v) in old)) == (
        (6764, 6) if A == RMP else (5358, 4))
    item = reader(fs, A)
    s, b, ops = item
    (_, _, path), = objects[s]
    (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(path.read_bytes()), {N}) if r[0] == s]
    assert raw == b
    fields = [(q, (k, v[:TABLES[q['offset']]] if k == 'table' else v)) for q, (k, v) in ops]
    records, blob = R.records(image, {A: ((s, b, fields), 'literals')}, blob)
    data = shared['data_refs'](folder, s, [q['offset'] for q, (k, _) in ops if k == 'data'])
    for off, v in data.items():
        if len(v) == 4:
            continue
        name = v[1]
        (x, refs, _), = objects[name]
        refs, = [rr for sym, raw, rr in fs if sym == name and raw == x]
        v[1:] = [R.short(name), x.hex(), [q for q, _ in refs],
                 [[k, R.short(w) if k == 'symbol' else w] for _, (k, w) in refs]]
    calls = []
    a = A
    for q, (k, v) in fields:
        if k != 'symbol':
            continue
        p = q['offset']
        addr = image.operand(a, p)
        dest = image.pointers.get(addr, addr) if q['kind'] == 9 else addr
        h = dict(off=p, address=addr, dest=dest, name=R.short(v))
        if dest in image.ends:
            t = image.body(dest)
            h.update(target=R.digest(t), extent=len(t))
            local = [r for r in objects.get(v, []) if r[2] == path] or objects.get(v, [])
            if len(local) == 1:
                x, child_fields, _ = local[0]
                h.update(size=len(x), source=R.digest(x))
                if len(x) == len(t):
                    m = R.compare(x, t, [r for r, _ in child_fields])
                    h['differences'] = len(m['non_relocation_difference_offsets'])
        calls.append(h)
    return records, blob, dict(control=[len(ctrl), R.digest(ctrl)], fde=frames.get(A)['fde'], target=R.digest(image.body(A)),
                cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), data=data, calls=calls,
                result=R.compare(b, image.body(A), [q for q, _ in fields]))


def check(doc, blob):
    records = R.unpack(doc)
    assert R.digest(R.NODE.read_bytes()) == doc['target_sha256'] == R.SHA
    assert [r['start'] for r in records] == list(CASES) and not R.reused(records)
    assert len(blob) == 12127
    print(R.SHA, R.measure(image, records, blob))
    for rec in records:
        a, i = rec['start'], rec['source_offset']
        verify(a, rec, doc['details'][hex(a)], blob[i:i+CASES[a][0]])


def verify(A, rec, doc, blob):
    N, fde, lsda, jt, TABLES, path, edges = CASES[A]
    assert len(blob) == N and doc['control'][0] == (6764 if A == RMP else 5358)
    assert 'ContentDeserializer' in rec['symbol'] and rec['symbol'].endswith('18deserialize_struct')
    print('baseline', doc['control'])
    packet = PACKETS / path
    parents = R.unpack(json.loads((packet / 'comparison.json').read_text(encoding="utf-8")))
    for a, off in edges:
        parent, = [p for p in parents if p['start'] == a]
        q, = [i for i, f in enumerate(parent['relocations']) if f['offset'] == off and f['kind'] == 4]
        assert parent['refers'][q] == ['symbol', rec['symbol']]
        assert image.at(a + off - 1, 1) == b'\xe8' and image.operand(a, off) == A
        print('caller', hex(a), 'call', hex(a + off - 1))
    fr = frames.get(A)
    assert fr['fde'] == doc['fde'] == fde and fr['size'] == N and len(doc['lsda']) == 2 * lsda
    assert U.compare(fr, frames.read, *(bytes.fromhex(doc[k]) for k in ('cie', 'cfi', 'lsda'))) == 0
    fields, t = rec['relocations'], image.body(A)
    m = R.compare(blob, t, fields)
    assert m == doc['result'] and m['relocation_qualified'] and doc['target'] == R.digest(t)
    print(hex(A), hex(A+N), 'raw', m['raw_equal_bytes'], 'fixed', m['non_relocation_bytes'])
    assert Counter(q['kind'] for q in fields) == ({2: 53, 4: 52, 9: 29} if A == RMP else {2: 47, 4: 49, 9: 29})
    assert all(q['width'] == 4 and q['addend'] == (image.operand(A, q['offset']) - jt - 4
               if q['offset'] in TABLES else -4) for q in fields)
    calls = {h['off']: h for h in doc['calls']}
    assert (len(calls), len(doc['data'])) == ((92, 11) if A == RMP else (87, 10))
    cursor = jt
    for off, length in TABLES.items():
        assert image.operand(A, off) == cursor
        cursor += length * 4
    assert cursor == jt + 120
    totals, destinations, names = Counter(), Counter(), Counter()
    methods, locations = set(), set()
    for q, (k, v) in zip(fields, rec['refers'], strict=True):
        p = q['offset']
        d = image.operand(A, p)
        if k == 'table':
            assert len(v) == TABLES[p] and all(0 <= i < N for i in v)
            assert not R.refers(image, A, p, ('table', v[::-1]))
            print('table', hex(d), len(v), v)
        elif k == 'strings':
            names[bytes.fromhex(v[0])] += 1
        elif k == 'bytes':
            names[bytes.fromhex(v)] += 1
        elif k == 'data':
            row = doc['data'][str(p)]
            if d in LOCATIONS:
                raw, source, line, col = row
                assert image.at(d, 24).hex() == raw and (line, col) == LOCATIONS[d]
                assert image.at(image.pointers[d], len(source)) == source.encode() and len(source) == 61
                locations.add(d)
                continue
            raw, sym, body, reloc, refs = row
            assert image.at(d, 32).hex() == raw and 'Expected$GT$3fmt' in sym
            dest = image.pointers[d+24]
            assert METHODS[d] == dest
            assert R.compare(bytes.fromhex(body), image.body(dest), reloc)['relocation_qualified']
            for field, what in zip(reloc, refs, strict=True):
                assert R.refers(image, dest, field['offset'], what) is not False
            methods.add(d)
        elif k == 'symbol':
            h = calls[p]
            assert h['address'] == d and h['name'] == v
            assert h['dest'] == (image.pointers.get(d, d) if q['kind'] == 9 else d)
            if q['kind'] == 4:
                assert blob[p-1] == 0xe8
            if 'extent' in h:
                y = image.body(h['dest'])
                assert len(y) == h['extent'] and R.digest(y) == h['target']
            totals['uncompared' if 'size' not in h else 'size gap' if h['size'] != h['extent']
                   else 'fixed gap' if h['differences'] else 'fixed equal'] += 1
            destinations[h['dest']] += 1
    assert methods == METHODS.keys() and locations == LOCATIONS.keys()
    assert names[bytes.fromhex(EXPECT)] and names[b'maxUsdcFee'] == 1
    assert all(names[key] == 2 for key in (b'name', b'description', b'initialUsd', b'nonce'))
    invalid, custom, option = (0x2f7fe90, 0x3046740, 0x398b460) if A == RMP else (0x45a8f80, 0x46f32c0, 0x39891d0)
    assert (destinations[invalid], destinations[custom]) == ((5, 11) if A == RMP else (4, 9))
    assert destinations[option] == 2 and all(h['differences'] == 0 for h in calls.values() if h['dest'] == option)
    if A != RMP:
        reader = calls[3338]
        assert reader['dest'] == 0x469a930 and 'Unvalidated' in reader['name']
        assert reader['differences'] == 0 and reader['size'] == 17
        assert image.at(0x469a930 + 7, 5) == bytes.fromhex('ba0b000000')
        assert image.at(image.operand(0x469a930, 3), 11) == b'Unvalidated'
        print('initialUsd', hex(reader['dest']), 'Unvalidated')
    print('fixed gaps', [(hex(h['dest']), h['differences']) for h in calls.values() if h.get('differences')])
    print('symbol sites', dict(totals))
    print('size gaps', sorted({(hex(h['dest']), h['size'], h['extent']) for h in calls.values()
                                if 'size' in h and h['size'] != h['extent']}))
    print('targets', {hex(a): n for a, n in destinations.items()})
    twins = [a for a, end in image.ends.items() if end-a == N and
             R.compare(blob, image.body(a), fields)['relocation_qualified']]
    assert sorted(twins) == ([0x2080ee0, A, 0x56aa8a0] if A == RMP else [0x20f9610, A])
    site = next(p for p, h in calls.items() if h['dest'] == invalid)
    assert len({image.operand(a, site) for a in twins}) == len(twins)
    assert not U.same_text(blob[:-1], bytes(N), t)
    changed = bytearray(blob)
    changed[site] ^= 1
    assert R.compare(changed, t, fields)['relocation_qualified']
    for i in (0, site-1, N-5):
        bad = bytearray(blob)
        bad[i] ^= 1
        assert not R.compare(bad, t, fields)['relocation_qualified']
    print('caller, unwind, locations, tables, methods, twin and corruption controls passed')


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-create-vault-content-"
    readers = [r for r in R.unpack(doc) if r["start"] in CASES]
    assert R.register(image, readers) == (2, 12127)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    # The incoming payload edges are checked above. R.reached alone cannot
    # see them because the caller FDEs are in other packets.
    windows = [R.window(r, image, called=set(CASES)) for r in readers]
    assert all(w["dependency"] == "vendored-crates" and w["component"] == "action-wire" for w in windows)
    base["replace_windows"](R.ROOT, {w["id"]: w for w in windows}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", nargs=2, type=Path, metavar=("BUILD", "DEPS"))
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
