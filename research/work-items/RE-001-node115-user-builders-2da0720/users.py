"""RE-001 #3906. Distinguish two 48-byte row layouts through their key readers."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-compact-builders-2da4e70'))
from compact import BCMP, FIXED, FREE, RESUME, c, check_cie, edge, fde_extents, helper
from compact import imported, lea, link_objects, linked, resolve, sha, unwind

CASES = {
    0x2da0720: ('alloc::string::String', [
        (0x27ada20, 0x27adc27), (0x27ab5a0, 0x27ab6bc), (0x27d5000, 0x27d51a6),
        (0x27dcc10, 0x27dcda5), (0x27f3990, 0x27f3b14)],
        0x24d8ae0, 0x26c8520, 0x2326020, 0x23a8330, 0x64e8258, 0x3700060, 0x2e04650, 0x2dda960),
    0x2dae7c0: ('map_rows::TokenName', [
        (0x27c4860, 0x27c4a6e), (0x27c5aa0, 0x27c5bbc), (0x280f410, 0x280f5b6),
        (0x2817820, 0x28179b5), (0x2810c70, 0x2810df4)],
        0x24d4870, 0x26c9120, 0x2325b70, 0x23abde0, 0x64e8628, 0x36e70b0, 0x2e042d0, 0x2dda520),
}


def anchors(t):
    for a, site, dst in [
        (0x27ada20, 0x27adb29, 0x1b8ddb0),
        (0x27c4860, 0x27c4972, 0x17ca1c0),
        (0x17ca1c0, 0x17ca1f5, 0x1b8ddb0),
        (0x27ada20, 0x27adb76, 0x17bf4a0),
        (0x27c4860, 0x27c49ba, 0x17bf4a0),
        (0x17bf4a0, 0x17bf50d, 0x1a03ff0),
        (0x17bf4a0, 0x17bf7bf, 0x17f9100),
        (0x27dcc10, 0x27dcceb, 0x1a29280),
        (0x2817820, 0x28178fb, 0x1a4b780),
        (0x1a29280, 0x1a2943b, 0x1b8ddb0),
        (0x1a4b780, 0x1a4b93b, 0x1b8ddb0),
        (0x27f3990, 0x27f3a2d, 0x1ddcd40),
        (0x2810c70, 0x2810d0d, 0x1de2070),
    ]:
        edge(t, a, site, dst)
        print(hex(a), hex(site), 'calls', hex(dst))
    for site in (0x17bf4f5, 0x17bf7a4):
        assert t.read(site, 9) == bytes.fromhex('48c744245014000000')
        print(hex(site), 'mov [rsp+0x50], 20')
    assert lea(t, 0x17f9224) == 0x64366f0 and t.rel[0x64366f0+24] == 0x26a1990
    assert lea(t, 0x26a19ac) == 0x43e1d1 and b'hex string or byte' in t.read(0x43e1d1, 48)
    print('hex/byte formatter', hex(t.rel[0x64366f0+24]), hex(lea(t, 0x26a19ac)))


def controls(t, a, source, rel, expected):
    code = t.read(a, 429)
    for delta in (-1, 1):
        assert not c.byte_progress.compare(source, t.read(a+delta, 429), rel)['relocation_qualified']
    masked = {r['offset']+j for r in rel for j in range(4)}
    for i in range(429):
        flip = bytearray(code)
        flip[i] ^= 1
        assert c.byte_progress.compare(source, flip, rel)['relocation_qualified'] == (i in masked)
        if i in masked:
            assert linked(a, flip, rel) != expected
    for other in CASES.keys() - {a}:
        twin = t.read(other, 429)
        assert c.byte_progress.compare(source, twin, rel)['relocation_qualified']
        assert linked(other, twin, rel) != expected


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    anchors(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    post = link_objects(root / 'link', 'retain')
    pairs, destinations, unwind_tables = set(), set(), {}
    public, models = {}, {}
    files = sorted(root.glob('map_rows.*.rcgu.o'))
    assert len(files) == 6
    for path in files:
        assert path.with_suffix('.thin-lto-after-pm.bc').stat().st_size
        o = c.Obj(path)
        exports = {s.name for s in o.st.iter_symbols() if s['st_info']['bind'] != 'STB_LOCAL'}
        for f in o.funcs:
            if f[0] in exports:
                assert f[0] not in public
                public[f[0]] = o, f
            if f[0].startswith('_RINvNtC') and 'small_map5build5build' in f[0] and 'User' in f[0]:
                name = c.demangle([f[0]])[0]
                assert name not in models
                models[name] = o, f
    assert len(models) == len(CASES)
    pool, rows = bytearray(), []
    for a, (key, callers, shrink, insert, drop, tree, slot, drift, vector, deque) in CASES.items():
        for src, call in callers:
            edge(t, src, call, a)
            print(hex(src), hex(call), 'build', hex(a))
        caller, site = callers[0]
        name = f'small_map::build::build::<{key}, map_rows::User>'
        o, f = models[name]
        assert frames[a]['end'] == t.fde[a] == a+len(f[1]) == a+429
        rel, code = c.rows_for(f), t.read(a, 429)
        result = c.byte_progress.compare(f[1], code, rel)
        assert result['relocation_qualified'] and result['equal_non_relocation_bytes'] == 385
        counts, bad, _ = c.operand_check(t, o, f, a)
        assert not bad and t.rel[slot] == drift
        expected = [shrink, insert, BCMP, drop, FREE, tree, slot, vector, RESUME, deque, RESUME]
        assert linked(a, code, rel) == expected
        print(hex(caller), hex(site), 'calls', hex(a), hex(a+429), name)
        print(sha(f[1]), sha(code), 'raw', result['raw_equal_bytes'], 'outside 385')
        assert t.read(a+0xbe, 4) == bytes.fromhex('4983c530')
        assert t.read(a+0x123, 4) == bytes.fromhex('4983fc40')
        eh = unwind(t, o, f, frames[a])
        eh['cie_hex'] = check_cie(t, o, f, frames[a])
        print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
        helpers = {}
        for r, dst, (_, k, sym, add) in zip(rel, expected, f[2], strict=True):
            assert k == (9 if dst in (BCMP, FREE, slot) else 4) and add == -4
            r['destination'] = hex(dst)
            if dst in (FREE, slot):
                r['pointee'] = hex(t.rel[dst])
            if dst in FIXED:
                assert sym.name.endswith(FIXED[dst])
            else:
                owner, child = resolve(o, sym, public)
                r['symbol'] = child[0]
                d = drift if dst == slot else dst
                h = helper(t, owner, child, d)
                assert h['status'] == ('length' if dst in (tree, slot) else 'qualified')
                [(unit, callee)] = post[child[0]]
                check = helper(t, unit, callee, d)
                assert check['status'] == 'qualified'
                pairs.add((child[0], d))
                destinations.add(d)
                if dst in (shrink, tree, slot):
                    eh2 = unwind(t, unit, callee, frames[d])
                    check_cie(t, unit, callee, frames[d])
                    assert unwind_tables.setdefault(d, eh2['lsda_hex']) == eh2['lsda_hex']
                    check['lsda'] = eh2['lsda_hex']
                print('link', hex(d), check)
                helpers[hex(d)] = h
                print('helper', hex(d), h['compiled'], h['linked'], h['status'], h.get('raw'))
        print('offset:type:disp:destination', *(f"{r['offset']}:{r['type']}:{d-a-r['offset']-4}:{hex(d)}"
                                               for r, d in zip(rel, expected, strict=True)))
        controls(t, a, f[1], rel, expected)
        rows.append(dict(start=a, end=t.fde[a], component='foundation', dependency=None, caller=hex(caller),
                         call_site=hex(site), symbol='SmallMap user layout '+name, rust_symbol=name,
                         offset=len(pool), body_sha256=sha(f[1]), target_body_sha256=sha(code), unwind=eh,
                         comparison=result, raw_equal_bytes=result['raw_equal_bytes'], operands=dict(counts),
                         helpers=helpers, relocations=rel))
        pool.extend(f[1])
    print('linked helper pairs', len(pairs), 'destinations', len(destinations),
          'LSDA', len(unwind_tables), sum(len(s)//2 for s in unwind_tables.values()))
    assert (len(pairs), len(destinations), len(unwind_tables)) == (14, 14, 6)
    for i in (0, 1, 3, 5, 6, 7, 9):
        assert len({r['relocations'][i]['symbol'] for r in rows}) == len(CASES)
        assert len({r['relocations'][i]['destination'] for r in rows}) == len(CASES)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('rejected 4 shifts, 858 flips with destination checks and 2 other-body substitutions')
    print('totals', len(pool), doc['raw_equal_bytes'], 'LSDA', sum(len(w['unwind']['lsda_hex'])//2 for w in rows))
    return {'bodies.bin': bytes(pool), 'census.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__
    for file, data in run(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            assert (HERE / file).read_bytes() == data
