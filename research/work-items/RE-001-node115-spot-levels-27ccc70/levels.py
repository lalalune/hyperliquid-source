"""RE-001 #3906. Level-map visitors for node #115. Input objects only."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PERP = HERE.parent / 'RE-001-node115-perp-levels-27dd7b0'
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-untriggered-map-27ffea0'))
from compare import ARRAY, BYTE, JSON, COPY, GOT, RESUME, c, edge, fde_extents, imports, sha, unwind

MAP = 'rmp_serde::decode::MapAccess'
# Format -> size, (visitor, site, reader) for spot and perpetual.
CASES = {
    MAP: (1321, (0x27ccc70, 0x1b5ca55, 0x1b31cf0), (0x279c010, 0x1bd1445, 0x1b28c80)),
    ARRAY: (1057, (0x27d30e0, 0x1b5cb03, 0x1a343f0), (0x27dd7b0, 0x1bd14f3, 0x1af7890)),
    JSON: (769, (0x2816e50, 0x2d6f971, 0x1de7420), (0x27cf300, 0x2d73f01, 0x1dc3a20)),
    BYTE: (1059, (0x28199c0, 0x1b5ce18, 0x2648a20), (0x27f4d20, 0x1bd1808, 0x26508a0)),
}
# Grow, build, Vec drop. Both grow slots resolve to the same function.
LINKS = [(0x64e6978, 0x2dab690, 0x277ac70), (0x64e6720, 0x2da8aa0, 0x277a0b0)]
SLOTS = {**GOT, 0x64e8558: 0x3701e90, 0x64e8490: 0x36f86a0,
          0x64e2578: 0x33ed210, 0x64e6978: 0x43bcc20, 0x64e6720: 0x43bcc20}
CHAINS = [
    (0x1850600, 0x1851a47, 0x17bd5f0, 0x17bd878, 0x267f4e0, 0x267f5a6, 0x1b68ce0,
     0x1b68f9a, 0x17e85f0, 0x17e8892, 0x18ddae0, 0x18ddcc7, 0x1b5c920),
    (0x1d7f620, 0x1d81c9b, 0x1e38090, 0x1e38152, 0x267d380, 0x267d449, 0x1f18c40,
     0x1f1938c, 0x1e3fc10, 0x1e3fd0f, 0x1f47e20, 0x1f480b6, 0x2d6f880),
    (0x19fd1b0, 0x19fd487, 0x17f8210, 0x17f8498, 0x2683890, 0x2683956, 0x1adb670,
     0x1adb92a, 0x17e9d70, 0x17ea012, 0x19fa340, 0x19fa527, 0x1bd1310),
    (0x1ee7330, 0x1ee79a8, 0x1e326f0, 0x1e327b2, 0x2677580, 0x2677649, 0x1f71600,
     0x1f71d4c, 0x1e40cd0, 0x1e40dcf, 0x1e53e00, 0x1e54096, 0x2d73e10),
]


def lea(t, site):
    b = t.read(site, 7)
    assert b[0] in (0x48, 0x4c) and b[1] == 0x8d and b[2] & 0xc7 == 5
    return site + 7 + struct.unpack_from('<i', b, 3)[0]


def anchors(t):
    imports(t)
    for chain, site in zip(CHAINS, [0x18de115, 0x1f482a4, 0x19fa975, 0x1e54284], strict=True):
        for i in range(0, len(chain)-1, 2):
            edge(t, *chain[i:i+3])
        assert chain[-3] <= site < t.fde[chain[-3]]
        assert t.read(lea(t, site), 6) == b'levels'
        print('levels', hex(site), 'calls', *map(hex, chain))
    for site in (0x1858ac0, 0x1d890e1):
        assert t.read(lea(t, site), 10) == b'spot_books'
    for site in (0x19fdf9c, 0x1ee7f56):
        assert b'struct PerpDex' in t.read(lea(t, site), 80)
    assert t.read(0x27ccc8f, 7) == bytes.fromhex('4181fc') + struct.pack('<I', (1 << 20)//136)
    for _, builder, _ in LINKS:
        assert t.read(builder + 0x4c, 7) == bytes.fromhex('483b9188000000')
    assert t.read(0x5f7454, 13) == b'duplicate key'
    assert t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)
    assert t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')
    assert t.read(0x641ccb8, 8) == struct.pack('<Q', 27)
    assert t.read(t.rel[0x641ccb0], 27) == b'failed to fill whole buffer'
    assert t.rel[0x64e2578] == 0x33ed210
    vt = lea(t, 0x33ed51c)
    assert vt == 0x646c070 and t.rel[vt+24] == 0x38db880
    assert lea(t, 0x38db88b) == 0x9451a0 and t.read(0x9451a0, 13) == b'a nonzero i64'
    assert t.read(0x33ed423, 4) == bytes.fromhex('480fbe0a')
    assert t.read(0x33ed432, 9) == bytes.fromhex('4885c90f84c2000000')
    print('key', hex(t.rel[0x64e2578]), hex(vt), hex(t.rel[vt+24]), 'a nonzero i64')


def destinations(fmt, reader, side):
    grow, build, vector = LINKS[side]
    free, panic, elem = 0x64df4a0, 0x64df4c0, 0x22ffc20
    msg, row, err = 0x5f7454, 0x2778250, 0x64df498
    if fmt == MAP:
        return [0x64df480, err, COPY, 0x64e2578, reader, grow, build, 0x641ccb0,
                elem, free, msg, 0x18bdb30, row, panic, vector, panic, elem, free, RESUME, panic]
    if fmt == JSON:
        head = [COPY, reader, grow, elem, free, build, msg, 0x2e322d0]
    else:
        head = [0x64df480] + ([err] if fmt == BYTE else [])
        head += [COPY, reader, grow, build, elem, free, msg, 0x18bdb30]
        head += [0x642e2b8, 0x64df520] if fmt == BYTE else [err]
    return head + [row, panic, elem, free, RESUME, panic, vector, RESUME, panic]


def bindings(t, obj, fn, a, target, want):
    symbols = [s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')
               for _, _, s, _ in fn[2]]
    result = []
    for r, sym, dst in zip(c.rows_for(fn), c.demangle(symbols), want, strict=True):
        off = r['offset']
        assert r['addend'] == -4 and a + off + 4 + struct.unpack_from('<i', target, off)[0] == dst
        if dst in SLOTS:
            assert r['type'] == 9 and t.rel[dst] == SLOTS[dst] and t.rel[dst] in t.fde
            r['pointee'] = hex(t.rel[dst])
        elif dst == COPY:
            assert r['type'] == 9 and sym == 'memcpy'
        elif dst in (0x5f7454, 0x641ccb0, 0x642e2b8):
            assert r['type'] == 2
            sym = {0x5f7454: 'duplicate key', 0x641ccb0: 'short read error',
                   0x642e2b8: 'serde_core count overflow Location'}[dst]
        elif dst == RESUME:
            assert r['type'] == 4 and sym == '_Unwind_Resume'
        else:
            assert r['type'] == 4 and dst in t.fde
        result.append(dict(r, symbol=sym, destination=hex(dst)))
    return result


def cleanup_paths(t):
    # Compare the two target control flows separately from the object score.
    # Consecutive entries describe the same blocks in different physical orders.
    first, second = 0x22ffc20, 0x2778250
    assert t.fde[first] - first == t.fde[second] - second == 243

    def signature(a, tree_first):
        b = t.read(a, 243)
        tree, small = (0x18, 0x56) if tree_first else (0x34, 0x18)
        assert b[0x13:0x16] == bytes.fromhex('48f7d9')  # neg rcx
        # The sentinel is the only 64-bit input for which NEG overflows.
        assert b[0x16] == (0x71 if tree_first else 0x70)
        assert 0x18 + b[0x17] == (small if tree_first else tree)
        if tree_first:
            assert b[small:small+2] == bytes.fromhex('734b')
            release = small+2
        else:
            assert b[small:small+6] == bytes.fromhex('0f8385000000')
            release = small+6
        assert b[tree+7] == 0x74 and tree+9+b[tree+8] == (0x6e if tree_first else 0x72)
        assert b[tree+60] == 0xeb and tree+62+b[tree+61] == (0x72 if tree_first else 0x76)
        assert b[release+20] == 0xeb and release+22+b[release+21] == 0xa3
        edge(t, a, a+0x96, 0x2447830)
        assert b[0xee] == 0xe8 and a+243+struct.unpack_from('<i', b, 0xef)[0] == RESUME
        for off in (release+16, 0xc1, 0xe7):
            assert a+off+4+struct.unpack_from('<i', b, off)[0] == 0x64df4a0
        common = 0x6e if tree_first else 0x72
        pad = common + 26
        assert b[pad:0x90] == bytes.fromhex('0f1f840000000000' if tree_first else '0f1f4000')
        return (b[:0x16], b[tree:tree+8], b[tree+9:tree+60], b[release:release+16],
                b[common:pad], b[0x90:0x97], b[0x9b:0xc1], b[0xc5:0xe7], b[0xeb:0xef])

    assert signature(first, False) == signature(second, True)
    print('cleanup JO/JNO block order', hex(first), hex(second), 'shared next 0x2447830')


def builder(t, deps, frames, side, symbols):
    a = LINKS[side][1]
    target = t.read(a, t.fde[a] - a)
    assert len(target) == 533
    collector, sort, vec, deque = [
        (0x23b1c90, 0x64e8558, 0x2de68b0, 0x2dea5a0),
        (0x23b8000, 0x64e8490, 0x2de3990, 0x2de8430),
    ][side]
    want = [0x22ffc20, collector, 0x64df4a0, 0x24d6ff0, 0x26cac90, sort, vec, 0x64df4c0,
            deque, 0x64df4c0, 0x22ffc20, 0x64df4a0, RESUME, 0x64df4c0]
    t.bylen.clear()
    t.bylen[len(target)].append(a)
    [(obj, fn)] = c.candidates(t, deps, 'map_rows')[a]
    assert c.demangle([fn[0]])[0] == symbols[a]
    rel = bindings(t, obj, fn, a, target, want)
    for r, dst in zip(rel, want, strict=True):
        if dst in (collector, sort, vec, deque, 0x24d6ff0, 0x26cac90):
            symbols[dst] = r['symbol']
        if dst == 0x22ffc20:
            assert symbols[dst] == r['symbol']
    eh = unwind(t, obj, fn, frames[a])
    assert target[0x9d:0xa3] == bytes.fromhex('4983fc407662')
    assert target[0x169:0x16f] == bytes.fromhex('4983fc15731a')
    for offset in (0x4f, 0xa0, 0x16c):
        changed = bytearray(target)
        changed[offset] ^= 1
        assert not c.byte_progress.compare(fn[1], changed, rel)['relocation_qualified']
    print('builder', hex(a), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
    print('builder fields', *(f"{r['offset']}:{r['type']}:{r['destination']}" for r in rel))
    print('stride, 64-entry and 21-entry mutations rejected')


def key_control(t, obj, fn, target):
    counts, bad, literals = c.operand_check(t, obj, fn, 0x33ed210)
    assert not bad and counts['jump-table'] == 1
    assert any(b'invalid value' in value for value in literals)
    rows = c.rows_for(fn)
    addresses = [0x33ed210 + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0]
                 for r in rows]
    assert addresses == [0x7718c4, 0x3816df0, 0x3822010, 0x64622f0, 0x37e2600, 0x37d3ac0,
                         0x646c070, 0x64dfed0, 0x452a050, 0x446a6b, 0x3046740]
    assert t.read(t.rel[0x64622f0], 27) == b'failed to fill whole buffer'
    assert t.rel[0x64dfed0] in t.fde
    # Toggle MOVSX to MOVZX and JE to JNE on separate copies.
    for site in (0x33ed425, 0x33ed436):
        corrupt = bytearray(target)
        corrupt[site - 0x33ed210] ^= 8 if site == 0x33ed425 else 1
        assert not c.byte_progress.compare(fn[1], corrupt, rows)['relocation_qualified']
    print('signed/zero controls rejected, key operands', *map(hex, addresses))


def helpers(t, deps, symbols):
    # Keep the best emitted definition of each actual relocation symbol, even on misses.
    objects = [c.Obj(p) for p in c.objects(deps, 'map_rows')]
    names = {f[0] for obj in objects for f in obj.funcs if 'Level' in f[0] or 'NonZero' in f[0] or 'PriorityKey' in f[0]}
    demangled = dict(zip(sorted(names), c.demangle(sorted(names)), strict=True))
    next_names = set()
    for obj in objects:
        for fn in obj.funcs:
            if demangled.get(fn[0]) != symbols[0x2778250] or len(fn[1]) != 243:
                continue
            if not c.byte_progress.compare(fn[1], t.read(0x2778250, 243), c.rows_for(fn))['relocation_qualified']:
                continue
            [(off, kind, sym, add)] = [r for r in fn[2] if r[0] == 0x97]
            assert kind == 4 and add == -4
            next_names.add(sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.'))
    [iterator] = c.demangle(sorted(next_names))
    assert 'PriorityKey' in iterator and 'IntoIter' in iterator
    symbols[0x2447830] = iterator
    for dst, symbol in sorted(symbols.items()):
        a = SLOTS.get(dst, dst)
        size = t.fde[a] - a
        target = t.read(a, size)
        options = set()
        for obj in objects:
            for fn in obj.funcs:
                if demangled.get(fn[0]) != symbol:
                    continue
                body = fn[1]
                if len(body) != size:
                    options.add((0, 0, len(body), sha(body), 0))
                    continue
                res = c.byte_progress.compare(body, target, c.rows_for(fn))
                ok = res['relocation_qualified'] and not c.operand_check(t, obj, fn, a)[1]
                if ok and a == 0x33ed210:
                    key_control(t, obj, fn, target)
                options.add((int(ok), res['raw_equal_bytes'], size, sha(body),
                             res['non_relocation_bytes'] - res['equal_non_relocation_bytes']))
        required = a in (0x33ed210, 0x2778250, 0x277ac70, 0x277a0b0, 0x1a343f0,
                         0x1de7420, 0x1af7890, 0x1dc3a20, 0x26508a0, 0x43bcc20, 0x2dab690,
                         0x2da8aa0, 0x23b1c90, 0x24d6ff0, 0x26cac90,
                         0x2de68b0, 0x2de3990, 0x2dea5a0)
        if not options:
            assert not required
            print('unresolved', hex(a), size)
            continue
        ok, raw, length, digest, diff = max(options)
        print('helper' if ok else 'miss', hex(a), size, 'source', length, digest,
              f'raw {raw} different outside fields {diff}' if length == size else 'extent mismatch')
        if required:
            assert ok


def run(args):
    t = c.Target()
    print('node115', c.SHA, args.market)
    side = int(args.market == 'perp')
    market = ('SpotMarket', 'PerpMarket')[side]
    layout = f'core::num::nonzero::NonZero<i64>, alt_state_decode::book::Level<alt_state_decode::book::{market}>'
    packet = [HERE, PERP][side]
    anchors(t)
    cleanup_paths(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    t.bylen.clear()
    cases = {}
    for fmt, (size, spot, perp) in CASES.items():
        a, site, reader = (spot, perp)[side]
        if 0x27c7750 <= a < 0x28182e0:
            cases[a] = (fmt, site, reader, size, (perp, spot)[side])
            t.bylen[size].append(a)
    found = c.candidates(t, args.deps, 'map_rows')
    pool, rows, symbols = bytearray(), [], {}
    for a, (fmt, site, reader, size, twin) in sorted(cases.items()):
        caller = CHAINS[2*side + int(fmt == JSON)][-1]
        edge(t, caller, site, a)
        [(obj, fn)] = found[a]
        name = c.demangle([fn[0]])[0]
        method = 'visit_map' if fmt == MAP else 'visit_seq'
        assert name.startswith(f'<small_map::de::MapVisitor<{layout}>') and fmt in name
        assert f'::{method}::' in name
        body = fn[1]
        assert len(body) == size and frames[a]['end'] == t.fde[a] == a + size
        target = t.read(a, size)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        assert not bad and b'duplicate key' in literals
        want = destinations(fmt, reader, side)
        rel = bindings(t, obj, fn, a, target, want)
        for r, dst in zip(rel, want, strict=True):
            if dst in LINKS[side] or dst in (reader, 0x2778250, 0x22ffc20, 0x64e2578):
                sym = r['symbol']
                if dst == 0x64e2578:
                    assert 'NonZero<i64>' in sym and 'any_num' in sym
                else:
                    assert market in sym and (layout in sym or fmt == MAP and dst == reader)
                assert symbols.setdefault(dst, sym) == sym
        comp = c.byte_progress.compare(body, target, rel)
        assert comp['relocation_qualified']
        assert not c.byte_progress.compare(body, bytes([target[0]^1])+target[1:], rel)['relocation_qualified']
        changed = bytearray(target)
        changed[rel[want.index(COPY)]['offset']] ^= 1
        assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
        try:
            bindings(t, obj, fn, a, changed, want)
        except AssertionError:
            pass
        else:
            raise ValueError('redirected memcpy accepted')
        other, call, element = twin
        edge(t, CHAINS[2*(1-side) + int(fmt == JSON)][-1], call, other)
        assert t.fde[other] - other == size
        alternative = t.read(other, size)
        assert c.byte_progress.compare(body, alternative, rel)['relocation_qualified']
        other_want = destinations(fmt, element, 1-side)
        bindings(t, obj, fn, other, alternative, other_want)
        differences = [y for x, y in zip(want, other_want, strict=True) if x != y]
        assert differences == [element, *LINKS[1-side]]
        eh = unwind(t, obj, fn, frames[a])
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol=f'SmallMap<{layout}>::{method} layout probe ({fmt})',
                         body_sha256=sha(body), target_body_sha256=sha(target), offset=len(pool),
                         raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp,
                         operands=dict(counts), relocations=rel, unwind=eh))
        print(hex(a), hex(t.fde[a]), hex(site), fmt, size, 'raw', comp['raw_equal_bytes'],
              'non-reloc', comp['equal_non_relocation_bytes'], 'fields', len(rel),
              'LSDA', len(eh['lsda_hex'])//2, 'other', hex(other), *map(hex, differences))
        pool.extend(body)
    builder(t, args.deps, frames, side, symbols)
    helpers(t, args.deps, symbols)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode changes and redirected memcpy controls passed')
    for filename, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (packet / filename).write_bytes(data)
        else:
            assert (packet / filename).read_bytes() == data, filename


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('market', choices=['spot', 'perp'])
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
