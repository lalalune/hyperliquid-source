"""RE-005 #3912. Twelve buffered action and variant readers."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))



# ELF start -> (extent, FDE, dispatch table base, parent, operand offset,
#               expectation stem, map keys). All offsets are in bytes.
ACTION = 0x36bf4f0
HIP = 0x3664f90
CASES = {
    0x39fa4c0: (5547, 0x12313e4, 0x7a7128, 0x36b6980, 5698,
                'NetChildVaultPositionsAction', 'childVaultAddresses assets'),
    0x3a3e650: (4752, 0x12326d4, 0x7a8654, ACTION, 7357,
                'NetChildVaultPositionsAction', 'childVaultAddresses assets'),
    0x39f6d70: (3424, 0x12312e8, 0x7a6ffc, ACTION, 10290,
                'OutcomeDeployAction', 'venue operation'),
    0x39d4d90: (4663, 0x1230868, 0x7a65cc, ACTION, 4298,
                'SubAccountSpotTransferAction', 'isDeposit subAccountUser token amount'),
    0x3a33170: (5457, 0x12323e0, 0x7a82e8, ACTION, 9304,
                'ApproveBuilderFeeAction', 'hyperliquidChain signatureChainId maxFeeRate builder nonce'),
    0x39bc110: (5112, 0x1230184, 0x7a5e58, ACTION, 10029,
                'UsdClassTransferAction', 'hyperliquidChain signatureChainId amount toPerp nonce'),
    0x3ad4580: (5733, 0x1237d44, 0x7ab0c0, 0x4693ce0, 573,
                'variant ValidatorL1VoteAction::ModifyAqav2',
                'technicalStaker treasuryStaker treasuryEvmAddress evmRebalanceContract token'),
    0x3b0fdf0: (4371, 0x123919c, 0x7ac508, 0x46943a0, 531,
                'variant ValidatorL1VoteAction::ModifyAqav2',
                'technicalStaker treasuryStaker treasuryEvmAddress evmRebalanceContract token'),
    0x3afa1f0: (3762, 0x1238a10, 0x7abe60, HIP, 943,
                'variant Hip3DeployAction::Star', 'dex operation'),
    0x3ae7b80: (3571, 0x1238380, 0x7ab7e4, HIP, 363,
                'variant Hip3DeployAction::InsertMarginTable', 'dex marginTable'),
    0x3b26140: (3157, 0x12399d0, 0x7acc6c, HIP, 1002,
                'variant Hip3DeployAction::SetFeeRecipient', 'dex feeRecipient'),
    0x3b041c0: (3050, 0x1238dac, 0x7ac154, HIP, 304,
                'variant Hip3DeployAction::SetSubDeployers', 'dex subDeployers'),
}
RMP = {0x39fa4c0, 0x3ad4580}


def expected(a):
    name, keys = CASES[a][-2:]
    return f'struct {name} with {len(keys.split())} elements'.encode()


def reader(rows, a):
    row, = [r for r in rows if ('18deserialize_struct' in r[0] or '14struct_variant' in r[0])
            and any(k == 'strings' and expected(a).hex() in v for _, (k, v) in r[2])
            and any('6custom' in str(v) and ('rmp_serde' in str(v)) == (a in RMP)
                    for _, (_, v) in r[2])]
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
    N = CASES[A][0]
    _, ctrl, old = reader(controls, A)
    if len(ctrl) == N:
        assert A in TWINS and R.compare(ctrl, image.body(A), [q for q, _ in old])['relocation_qualified']
    else:
        assert A not in TWINS
    item = reader(fs, A)
    s, b, ops = item
    (_, _, path), = objects[s]
    (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(path.read_bytes()), {N}) if r[0] == s]
    assert raw == b
    count = len(CASES[A][-1].split())
    fields = [(q, (k, v[:15 if q['addend'] == -4 else count] if k == 'table' else v))
              for q, (k, v) in ops]
    records, blob = R.records(image, {A: ((s, b, fields), 'literals')}, blob)
    data = shared['data_refs'](folder, s, [q['offset'] for q, (k, _) in ops if k == 'data'])
    for off, v in data.items():
        if len(v) == 4:
            if v[1].endswith('/src/bytes.rs'):
                # The build directory is variable. Preserve the raw record in the build log.
                assert v[1] == str(folder / 'src/bytes.rs')
                assert int.from_bytes(bytes.fromhex(v[0])[8:16], 'little') == len(v[1].encode())
                print('different source location', hex(A), off, v)
                v[:2] = [None, 'src/bytes.rs']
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


TWINS = {0x3ad4580: [0x2159540, 0x57978c0], 0x3b0fdf0: [0x214fe50]}
LOCATIONS = {0x6473b50: (1641, 21), 0x6473fa0: (1716, 31)}
MORE = {0x39fa4c0: (0x36bd1f0, 5693), 0x39d4d90: (0x36b8c90, 2561),
        0x3a33170: (0x36b8c90, 7420), 0x39bc110: (0x36b8c90, 8123),
        0x39f6d70: (0x36b8c90, 8375)}


def check(doc, blob):
    records = R.unpack(doc)
    assert R.digest(R.NODE.read_bytes()) == doc['target_sha256'] == R.SHA
    assert [r['start'] for r in records] == list(CASES) and not R.reused(records)
    assert len(blob) == 52599
    print(R.SHA, R.measure(image, records, blob))
    assert Counter(q['kind'] for r in records for q in r['relocations']) == {2: 449, 4: 493, 9: 216}
    for rec in records:
        a, i = rec['start'], rec['source_offset']
        verify(a, rec, doc['details'][hex(a)], blob[i:i+CASES[a][0]])


def verify(A, rec, doc, blob):
    N, fde, jt, caller, operand, name, keys = CASES[A]
    n = len(keys.split())
    assert len(blob) == N and (doc['control'][0] == N) == (A in TWINS)
    assert rec['symbol'].endswith('14struct_variant' if '::' in name else '18deserialize_struct')
    print(hex(A), name, 'baseline', doc['control'])
    edges = [(caller, operand)] + ([MORE[A]] if A in MORE else [])
    for a, off in edges:
        path = {ACTION: 'RE-005-i3912-json-action-readers', 0x36b8c90: 'RE-005-i3912-action-decode-outlined',
                0x36b6980: 'RE-005-i3912-rmp-action-input', 0x36bd1f0: 'RE-005-i3912-rmp-action-input'
                }.get(a, 'RE-010-alt-action-deserializers')
        packet = PACKETS / path
        parents = R.unpack(json.loads((packet / 'comparison.json').read_text(encoding="utf-8")))
        parent, = [p for p in parents if p['start'] == a]
        q, = [i for i, f in enumerate(parent['relocations']) if f['offset'] == off and f['kind'] == 4]
        assert parent['refers'][q] == ['symbol', rec['symbol']]
        assert image.at(a + off - 1, 1) == b'\xe8' and image.operand(a, off) == A
        print('caller', hex(a), 'call', hex(a + off - 1))
    fr = frames.get(A)
    assert fr['fde'] == doc['fde'] == fde and fr['size'] == N and doc['lsda']
    assert U.compare(fr, frames.read, *(bytes.fromhex(doc[k]) for k in ('cie', 'cfi', 'lsda'))) == 0
    fields, t = rec['relocations'], image.body(A)
    m = R.compare(blob, t, fields)
    assert m == doc['result'] and m['relocation_qualified'] and doc['target'] == R.digest(t)
    print(hex(A), hex(A+N), 'raw', m['raw_equal_bytes'], 'fixed', m['non_relocation_bytes'])
    assert all(q['width'] == 4 for q in fields)
    calls = {h['off']: h for h in doc['calls']}
    assert len(calls) == len(doc['calls']) == sum(k == 'symbol' for k, _ in rec['refers'])
    assert len(doc['data']) == sum(k == 'data' for k, _ in rec['refers'])
    tables = sorted((image.operand(A, q['offset']), len(v))
                    for q, (k, v) in zip(fields, rec['refers']) if k == 'table')
    cursor = jt
    assert [length for _, length in tables] == ([15] if n == 2 else [15, n, n, n])
    for address, length in tables:
        assert address == cursor
        cursor += length * 4
    totals, destinations, names = Counter(), Counter(), Counter()
    methods, locations = set(), set()
    for q, (k, v) in zip(fields, rec['refers'], strict=True):
        p = q['offset']
        d = image.operand(A, p)
        if k == 'table':
            assert q['addend'] == d - jt - 4 and all(0 <= i < N for i in v)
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
            if d == 0x6483b40:
                assert row == [None, 'src/bytes.rs', 126, 22]
                assert image.at(d+8, 16) == bytes.fromhex('40000000000000006100000002000000')
                assert image.at(image.pointers[d], 64).endswith(b'/primitive-types/src/lib.rs')
                print('source location gap', p, hex(d), 'primitive-types/src/lib.rs 97:2')
                continue
            raw, sym, body, reloc, refs = row
            assert image.at(d, 32).hex() == raw and 'Expected$GT$3fmt' in sym
            dest = image.pointers[d+24]
            print('Expected method', hex(d), hex(dest))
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
    assert methods and 0x6473fa0 in locations
    assert names[expected(A)] and all(names[key.encode()] >= 2 for key in keys.split())
    invalid = 0x2f7fe90 if A in RMP else 0x45a8f80
    assert destinations[invalid] == (2 if A in TWINS else 3 if n == 2 else 4)
    unknown = 0x2f7fe00 if A in RMP else 0x45a8ef0
    if name == 'NetChildVaultPositionsAction':
        assert destinations[unknown] == 2
        helpers = (0x3a9d450, 0x3aa08f0) if A in RMP else (0x3a9ed00, 0x3aa3b10)
        for dest in (*helpers, 0x3b64f40):
            assert destinations[dest] == 2
            assert all(h['differences'] == 0 for h in calls.values() if h['dest'] == dest)
    else:
        assert not destinations[unknown]
    print('fixed gaps', [(hex(h['dest']), h['differences']) for h in calls.values() if h.get('differences')])
    print('symbol sites', dict(totals))
    print('size gaps', sorted({(hex(h['dest']), h['size'], h['extent']) for h in calls.values()
                                if 'size' in h and h['size'] != h['extent']}))
    print('targets', {hex(a): n for a, n in destinations.items()})
    twins = [a for a, end in image.ends.items() if end-a == N and
             R.compare(blob, image.body(a), fields)['relocation_qualified']]
    assert sorted(twins) == sorted([A] + TWINS.get(A, []))
    site = next(p for p, h in calls.items() if h['dest'] == invalid)
    print('invalid_length', [(hex(a), hex(image.operand(a, site))) for a in twins])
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
    R.PREFIX = "node115-aw-buffered-actions-"
    readers = [r for r in R.unpack(doc) if r["start"] in CASES]
    assert R.register(image, readers) == (12, 52599)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    windows = [R.window(r, image) for r in readers]
    assert all(w["dependency"] == "vendored-crates" and w["component"] == "action-wire" for w in windows)
    base["replace_windows"](R.ROOT, {}, pins)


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
