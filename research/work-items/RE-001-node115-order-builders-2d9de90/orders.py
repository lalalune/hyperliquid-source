"""RE-001 #3906. Bind five order readers to two different SmallMap constructors."""
import argparse
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-text-builders-2dacee0'))
from builders import FIXED, FREE, RESUME, PANIC, c, check_cie, edge, fde_extents, helper
from builders import imported, linked, resolve, sha, unwind

SPOT = HERE.parent / 'RE-001-node115-spot-orders-27f5810'
PERP = HERE.parent / 'RE-001-node115-untriggered-map-27ffea0'
CASES = {
    0x2d9de90: ('PerpMarket', PERP, [0x27d4000, 0x27ffea0, 0x28010b0],
                0x23a26f0, 0x64e81a0, 0x36f88f0, 0x2de56d0, 0x3eb1520, 0x36d14a0),
    0x2d9e0c0: ('SpotMarket', SPOT, [0x27f5810, 0x280e570],
                0x23ac770, 0x64e81a8, 0x36f2d20, 0x2de5730, 0x3e9b5a0, 0x36d1500),
}


def callers(t, a, packet, starts, name):
    data = (packet / 'census.json').read_bytes()
    doc = json.loads(data)
    print(packet.name, sha(data))
    if not (doc['target_sha256'] == c.SHA):
        raise AssertionError()
    if not (sorted(w['start'] for w in doc['windows']) == sorted(starts)):
        raise AssertionError()
    calls = []
    for w in doc['windows']:
        src = w['start']
        if not (t.fde[src] == w['end']):
            raise AssertionError()
        if not (sha(t.read(src, w['end']-src)) == w['target_body_sha256']):
            raise AssertionError()
        [r] = [r for r in w['relocations'] if r['symbol'] == name]
        if not (r['destination'] == hex(a)):
            raise AssertionError()
        site = src+r['offset']-1
        edge(t, src, site, a)
        print(hex(src), hex(site), 'calls', hex(a))
        calls.append((src, site))
    return calls[0]


def controls(t, a, source, rel, expected):
    code = t.read(a, len(source))
    for shift in (-1, 1):
        if not (not c.byte_progress.compare(source, t.read(a+shift, len(code)), rel)['relocation_qualified']):
            raise AssertionError()
    masked = {r['offset']+i for r in rel for i in range(4)}
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        if not (c.byte_progress.compare(source, bad, rel)['relocation_qualified'] == (i in masked)):
            raise AssertionError()
        if i in masked:
            if not (linked(a, bad, rel) != expected):
                raise AssertionError()
    [other] = CASES.keys() - {a}
    twin = t.read(other, len(code))
    if not (c.byte_progress.compare(source, twin, rel)['relocation_qualified']):
        raise AssertionError()
    actual = linked(other, twin, rel)
    if not ([r['offset'] for r, x, y in zip(rel, actual, expected, strict=True) if x != y] == [308, 502, 539]):
        raise AssertionError()


def symbols(paths):
    public, byname = {}, {}
    for path in paths:
        obj = c.Obj(path)
        exports = {s.name for s in obj.st.iter_symbols() if s['st_info']['bind'] != 'STB_LOCAL'}
        for f in obj.funcs:
            if f[0] in exports:
                if not (f[0] not in public):
                    raise AssertionError()
                public[f[0]] = obj, f
            if 'UntriggeredOrder' in f[0]:
                byname.setdefault(f[0], []).append((obj, f))
    return public, dict(zip(c.demangle(list(byname)), byname.values(), strict=True))


def support(t, market, tree, tree_name, sort, stable, trees):
    # No credit for the collector prefix or supporting functions.
    if market == 'PerpMarket':
        vector, bulk, slot, drift, quick, quick_fn = 0x22ce0d0, 0x1ce1710, 0x64e5280, 0x36ec220, 0x64ea588, 0x4277ab0
    else:
        vector, bulk, slot, drift, quick, quick_fn = 0x22ce530, 0x1d2bcd0, 0x64e55a0, 0x36eefe0, 0x64ea400, 0x42e9070
    [(obj, f)] = trees[tree_name]
    code = t.read(tree, t.fde[tree]-tree)
    if not (len(f[1]) == 401 and len(code) == 376):
        raise AssertionError()
    rel = c.rows_for(f)[:7]
    if not ([r['offset'] for r in rel] == [23, 88, 207, 271, 310, 331, 344]):
        raise AssertionError()
    if not (all(r['type'] in (4, 9) and r['addend'] == -4 for r in rel)):
        raise AssertionError()
    dest = linked(tree, code, rel)
    if not (dest == [vector, 0x64df480, bulk, FREE, 0x26c8a00, 0x64df490, slot]):
        raise AssertionError()
    if not (t.rel[slot] == drift and t.rel[0x64df490] == 0x141e251):
        raise AssertionError()
    if not (linked(tree, code, [dict(offset=364), dict(offset=372)]) == [0x242d820, RESUME]):
        raise AssertionError()
    diff = c.byte_progress.compare(f[1][:353], code[:353], rel)
    if not (diff['relocation_qualified'] and f[1][353] == 0x48 and code[353] == 0xeb):
        raise AssertionError()
    print('collector', hex(tree), sha(f[1]), sha(code), '401/376, prefix only', diff)
    print('collector calls', *map(hex, dest), 'sort', hex(drift),
          'tails', f[1][353:].hex(), code[353:].hex())
    [(unit, child)] = trees[c.demangle([f[2][0][2].name])[0]]
    h = helper(t, unit, child, vector)
    if not (h['status'] == 'qualified'):
        raise AssertionError()
    print('collector Vec', hex(vector), h)
    for tag, d, destinations in [
        ('::drift::sort::<', sort, [quick, 0x64df508, quick, quick, 0x64df508, 0x64df508, 0x64df508, quick]),
        ('as core::ops::drop::Drop>::drop', 0x24fc7a0, [FREE]*3),
    ]:
        [(unit, child)] = [pair for name, pairs in stable.items() if market in name and tag in name
                           for pair in pairs if len(pair[1][1]) == t.fde[d]-d]
        h = helper(t, unit, child, d)
        if not (h['status'] == 'qualified'):
            raise AssertionError()
        if not (linked(d, t.read(d, t.fde[d]-d), c.rows_for(child)) == destinations):
            raise AssertionError()
        print('support', hex(d), tag, h, *map(hex, destinations))
    if not (t.rel[quick] == quick_fn):
        raise AssertionError()
    print('quicksort', hex(quick), hex(quick_fn))


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    runpy.run_path(str(SPOT / 'compare.py'))['paths'](t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    pool, rows = bytearray(), []
    files = sorted((root / 'local').glob('map_rows.*.rcgu.o'))
    if not (len(files) == 5 and all(p.with_suffix('.thin-lto-after-pm.bc').stat().st_size for p in files)):
        raise AssertionError()
    public, models = symbols(files)
    post = sorted((root / 'common').glob('retain.map_rows.*.rcgu.o'))
    if not (len(post) == 4 and all(p.with_suffix('.thin-lto-after-pm.bc').stat().st_size for p in post)):
        raise AssertionError()
    _, stable = symbols(post)
    six = sorted((root / 'trees').glob('retain.map_rows.*.rcgu.o'))
    if not (len(six) == 6 and all(p.with_suffix('.thin-lto-after-pm.bc').stat().st_size for p in six)):
        raise AssertionError()
    _, trees = symbols(six)
    for a, (market, packet, starts, tree, slot, drift, deque, sort, drop) in CASES.items():
        name = ('small_map::build::build::<alt_state_decode::Oid, '
                f'alt_state_decode::book::UntriggeredOrder<alt_state_decode::book::{market}>>')
        [(o, f)] = models[name]
        caller, site = callers(t, a, packet, starts, name)
        if not (frames[a]['end'] == t.fde[a] == a+len(f[1]) == a+557):
            raise AssertionError()
        code = t.read(a, len(f[1]))
        rel = c.rows_for(f)
        result = c.byte_progress.compare(f[1], code, rel)
        if not (result['relocation_qualified'] and result['equal_non_relocation_bytes'] == 513):
            raise AssertionError()
        counts, bad, _ = c.operand_check(t, o, f, a)
        if not (not bad and t.rel[slot] == drift):
            raise AssertionError()
        expected = [FREE, tree, FREE, 0x24d0c60, 0x26c8a00, slot, 0x2de0120, RESUME, deque, RESUME, PANIC]
        if not (linked(a, code, rel) == expected):
            raise AssertionError()
        if not (code[0x50:0x57] == bytes.fromhex('483b91e0000000')):
            raise AssertionError()
        if not (code[0x105:0x109] == bytes.fromhex('4983fc40')):
            raise AssertionError()
        if not (code[0x1c9:0x1cd] == bytes.fromhex('4983fc15')):
            raise AssertionError()
        print(hex(a), hex(t.fde[a]), name)
        print(sha(f[1]), sha(code), 'raw', result['raw_equal_bytes'], 'outside 513')
        eh = unwind(t, o, f, frames[a])
        eh['cie_hex'] = check_cie(t, o, f, frames[a])
        print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
        helpers = {}
        for r, dst, (_, k, sym, add) in zip(rel, expected, f[2], strict=True):
            if not (k == (9 if dst in (FREE, slot, PANIC) else 4) and add == -4):
                raise AssertionError()
            r['destination'] = hex(dst)
            if k == 9:
                r['pointee'] = hex(t.rel[dst])
            if dst in FIXED:
                if not (sym.name.endswith(FIXED[dst])):
                    raise AssertionError()
            else:
                if dst == 0x2de0120:
                    # Both relocation records select the same aliased vector drop.
                    variants = [g for g in o.funcs if g[3] == sym['st_shndx'] and g[4] == sym['st_value']]
                    if not (len(variants) == 2 and variants[0][1] == variants[1][1]):
                        raise AssertionError()
                    if not ({g[0].split('Market')[0][-4:] for g in variants} == {'Spot', 'Perp'}):
                        raise AssertionError()
                    [child] = [g for g in variants if g[0] == sym.name]
                    owner = o
                else:
                    owner, child = resolve(o, sym, public)
                r['symbol'] = c.demangle([child[0]])[0]
                if not (market in r['symbol'] or dst == 0x2de0120):
                    raise AssertionError()
                d = drift if dst == slot else dst
                h = helper(t, owner, child, d)
                print(hex(d), h)
                if dst == slot:
                    if not (h['status'] == 'code'):
                        raise AssertionError()
                    [(unit, sort_fn)] = stable[r['symbol']]
                    aux = helper(t, unit, sort_fn, drift)
                    if not (aux['status'] == 'qualified'):
                        raise AssertionError()
                    aux['unwind'] = unwind(t, unit, sort_fn, frames[drift])
                    check_cie(t, unit, sort_fn, frames[drift])
                    if not (linked(drift, t.read(drift, 258), c.rows_for(sort_fn)) == [
                        0x64df498, 0x64df480, sort, FREE, 0x64df498, drop, RESUME, PANIC]):
                        raise AssertionError()
                    print('separate sort link', hex(drift), aux)
                    h['second_build'] = aux
                elif dst == tree:
                    if not (h['status'] == 'length' and h['compiled'] == 3140):
                        raise AssertionError()
                    support(t, market, tree, r['symbol'], sort, stable, trees)
                else:
                    if not (h['status'] == 'qualified'):
                        raise AssertionError()
                    if dst in (0x24d0c60, deque):
                        h['unwind'] = unwind(t, owner, child, frames[d])
                        check_cie(t, owner, child, frames[d])
                    if dst == deque:
                        if not (linked(d, t.read(d, 92), c.rows_for(child)) == [0x24fc7a0, FREE, FREE, RESUME]):
                            raise AssertionError()
                helpers[hex(d)] = h
        print('offset:type:disp:destination', *(f"{r['offset']}:{r['type']}:{d-a-r['offset']-4}:{hex(d)}"
                                               for r, d in zip(rel, expected, strict=True)))
        controls(t, a, f[1], rel, expected)
        rows.append(dict(start=a, end=t.fde[a], component='foundation', dependency=None, caller=hex(caller),
                         call_site=hex(site), symbol='SmallMap order rows '+name, rust_symbol=name,
                         offset=len(pool), body_sha256=sha(f[1]), target_body_sha256=sha(code), unwind=eh,
                         comparison=result, raw_equal_bytes=result['raw_equal_bytes'], operands=dict(counts),
                         helpers=helpers, relocations=rel))
        pool.extend(f[1])
    for i in (1, 5, 8):
        if not (len({r['relocations'][i]['symbol'] for r in rows}) == len(CASES)):
            raise AssertionError()
        if not (len({r['relocations'][i]['destination'] for r in rows}) == len(CASES)):
            raise AssertionError()
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('rejected 4 shifts, 1114 flips with destination checks and 2 other-body substitutions')
    print('totals', len(pool), doc['raw_equal_bytes'], 'LSDA', sum(len(w['unwind']['lsda_hex'])//2 for w in rows))
    return {'bodies.bin': bytes(pool), 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    for file, data in run(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            if not ((HERE / file).read_bytes() == data):
                raise AssertionError()
