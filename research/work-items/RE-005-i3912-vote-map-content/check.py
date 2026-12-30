"""RE-005 #3912. Four serde content readers below VoteGlobalAction."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))

# Each row lists the target's direct call chain from VoteGlobalAction
# as (opcode, callee) pairs up to the last newtype reader.
CASES = {
    0x3953c80: (1403, 0x7a3a8c, 'Address$C$bool', [(0x468a59d, 0x3b29870), (0x3b29880, 0x3a9f4e0)]),
    0x3956860: (1396, 0x7a3d4c, 'Index$C$bool', [(0x46898e2, 0x3b28150), (0x3b28160, 0x3a9e7e0)]),
    0x395bbd0: (1396, 0x7a41a8, 'Address$C$u64', [(0x4689d53, 0x3b284d0), (0x3b284e0, 0x3973940),
                                                (0x3973afc, 0x468c320), (0x468c422, 0x3a9be40)]),
    0x395e460: (1405, 0x7a4410, 'Hash$C$bool', [(0x4689efb, 0x3b285c0), (0x3b285d0, 0x3aa3ca0)]),
}


def collect(folder):
    objects = {}
    for path in sorted(folder.glob('*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for s, x, ops in R.read_object(path)[0]:
            objects.setdefault(s, []).append((x, ops, path))
    fs = R.read_objects(folder)
    accepted, detail = {}, {}
    for a, (n, _, shape, _) in CASES.items():
        item, = [row for row in fs if len(row[1]) == n and 'deserialize_any' in row[0]
                 and any(k == 'symbol' and shape in v for q, (k, v) in row[2])]
        accepted[a] = item, 'literals'
        s, b, f = item
        (_, _, path), = objects[s]
        (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(path.read_bytes()), {n}) if r[0] == s]
        assert raw == b
        vt, loc = shared['data_refs'](folder, s, [n-227, n-155]).values()
        (fmt, rows, _), = objects[vt[1]]
        calls = []
        for q, (k, v) in f:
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
                    x, fields, _ = local[0]
                    h.update(size=len(x), source=R.digest(x))
                    if len(x) == len(t):
                        m = R.compare(x, t, [r for r, _ in fields])
                        h['differences'] = len(m['non_relocation_difference_offsets'])
            calls.append(h)
        detail[hex(a)] = dict(fde=frames.get(a)['fde'], target=R.digest(image.body(a)),
                              cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), location=loc,
                              vtable=[vt[0], R.short(vt[1]), fmt.hex(), [r for r, _ in rows]], calls=calls,
                              result=R.compare(b, image.body(a), [q for q, _ in f]))
    records, blob = R.records(image, accepted, b'')
    return dict(R.pack(records), detail=detail), blob


def check(doc, blob):
    records = R.unpack(doc)
    assert doc['target_sha256'] == R.SHA and [r['start'] for r in records] == list(CASES)
    assert len(blob) == 5600 and not R.reused(records)
    print(R.SHA, R.measure(image, records, blob))
    for rec in records:
        a = rec['start']
        n, jt, shape, chain = CASES[a]
        parent = 0x4689590
        for pc, dst in chain:
            assert parent <= pc < image.ends[parent]-4 and image.at(pc, 1) == b'\xe8'
            assert image.operand(pc, 1) == dst
            parent = dst
        assert image.ends[parent]-parent == 366
        for delta in (67, 161, 236):
            assert image.at(parent+delta, 1) == b'\xe8' and image.operand(parent, delta+1) == a
        row, fr = doc['detail'][hex(a)], frames.get(a)
        assert fr['fde'] == row['fde'] and fr['size'] == n and len(row['lsda']) == 232
        assert U.compare(fr, frames.read, *(bytes.fromhex(row[k]) for k in ('cie', 'cfi', 'lsda'))) == 0
        b, t = blob[rec['source_offset']:][:n], image.body(a)
        fields = rec['relocations']
        m = R.compare(b, t, fields)
        assert m == row['result'] and row['target'] == R.digest(t)
        print(hex(a), hex(fr['fde']), shape, n, 'raw', m['raw_equal_bytes'], 'fixed', m['non_relocation_bytes'])
        assert 'deserialize_any' in rec['symbol']
        assert all(q['width'] == 4 and q['addend'] == -4 for q in fields)
        assert [q['offset'] for q in fields if q['kind'] == 2] == [25, n-227, n-155]
        assert image.operand(a, 25) == jt
        k, table = rec['refers'][0]
        assert k == 'table' and len(table) == 22 and all(0 <= i < n for i in table)
        assert not R.refers(image, a, 25, ('table', table[::-1]))
        vraw, symbol, fmt, refs = row['vtable']
        assert image.operand(a, n-227) == 0x6473b80 and image.at(0x6473b80, 32).hex() == vraw
        assert 'ExpectedInSeq' in symbol and image.pointers[0x6473b98] == 0x5c4ef80
        assert R.compare(bytes.fromhex(fmt), image.body(0x5c4ef80), refs)['relocation_qualified']
        raw, path, line, col = row['location']
        assert image.operand(a, n-155) == 0x6473b68 and image.at(0x6473b68, 24).hex() == raw
        assert image.at(image.pointers[0x6473b68], len(path)) == path.encode()
        assert (line, col) == (1532, 21) and bytes.fromhex(raw)[8:] == bytes.fromhex('3d00000000000000fc05000015000000')
        calls = {h['off']: h for h in row['calls']}
        assert len(calls) == len(fields)-3
        totals = Counter()
        for q, (k, v) in zip(fields, rec['refers'], strict=True):
            if k != 'symbol':
                continue
            p = q['offset']
            h = calls[p]
            d = image.operand(a, p)
            assert h['address'] == d and h['name'] == v
            assert h['dest'] == (image.pointers.get(d, d) if q['kind'] == 9 else d)
            if 'extent' in h:
                y = image.body(h['dest'])
                assert len(y) == h['extent'] and R.digest(y) == h['target']
            totals['uncompared' if 'size' not in h else 'size gap' if h['size'] != h['extent']
                   else 'fixed gap' if h['differences'] else 'fixed equal'] += 1
        assert shape in calls[n-134]['name']
        print(dict(totals), [(calls[i]['size'], calls[i]['extent']) for i in (135, 327)])
        assert not U.same_text(b[:-1], bytes(n), t)
        for i in (0, table[0], 134, 326):
            bad = bytearray(b)
            bad[i] ^= 1
            assert not R.compare(bad, t, fields)['relocation_qualified']
        print('caller chain, unwind, table, bounds and corruption controls passed')
def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-vote-map-content-"
    readers = [r for r in R.unpack(doc) if r["start"] in CASES]
    assert R.register(image, readers) == (4, 5600)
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
    ap.add_argument("--build", type=Path, metavar="BUILD")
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
