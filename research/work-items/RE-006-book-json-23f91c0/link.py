"""Static RE-006 placement for the first two pretty JSON writer groups on #115."""
from collections import Counter
import importlib.util
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
spec = importlib.util.spec_from_file_location('entry', ITEMS/'RE-006-i3915-entry-levels-link/link.py')
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)

# Levels, Entry, their direct parents, named Levels, vacant variant, iterator advance.
GROUPS = [
    ([(0x23f91c0, 0x22f79d0), (0x23f93d0, 0x22f71e0)],
     [(0x2404b10, 0x25b8620), (0x2405200, 0x25a2910)], 0x23f8dd0, 0x2385020, 0x2389af0),
    ([(0x38ce1d0, 0x4654660), (0x38ce3e0, 0x464be20)],
     [(0x4219310, 0x464e850), (0x4219690, 0x4650810)], 0x38ce820, 0x41d5560, 0x37c5dd0),
]


def lea(t, a, i):
    b = t.code(a)
    assert b[i-3:i-1] in (b'\x48\x8d', b'\x4c\x8d') and b[i-1] & 0xc7 == 5
    return a+i+4+struct.unpack_from('<i', b, i)[0]


def bindings(t, g, named, vacant):
    entry.prior(t, entry.PROBE, named)
    entry.prior(t, entry.PROBE, vacant)
    c = entry.calls(t, vacant)
    key = lea(t, vacant, 0xfd)
    levels = lea(t, named, 0x7d)
    assert t.read('.rodata', key, 2) == b'vo'
    assert t.read('.rodata', levels, 6) == b'levels'
    links = {b'o': key+1, b'levels': levels, 'serialize_newtype_variant': vacant,
             'do_reserve_and_handle': c[0xcf], 'format_escaped_str_contents': c[0x109]}
    assert len(t.code(c[0xcf])) == 142 and len(t.code(c[0x109])) == 552

    # The two copies of the serde_json Location pair in group two are distinct.
    add = lea(t, vacant, 0x386)
    lev_add = lea(t, 0x38cac80, 0x368) if g else add
    if g:
        assert lea(t, 0x38cac80, 0x375) == lev_add - 24 != add - 24
    locs = {a+delta: (line, 9) for a in {add, lev_add}
            for delta, line in [(0, 2022), (-24, 2032)]}
    got = {0x64df508: 'memcpy', 0x64df520: 'panic_const_add_overflow',
           0x64df848: 'panic_const_sub_overflow'}
    roles = {'panic_const_add_overflow': 0x1681da0, 'panic_const_sub_overflow': 0x1681e40}
    data = t.elf.get_section_by_name('.data.rel.ro')
    t.sections['.data.rel.ro'] = data['sh_addr'], data.data()
    dyn = t.elf.get_section_by_name('.dynsym')
    seen = set()
    for r in t.elf.get_section_by_name('.rela.dyn').iter_relocations():
        p, k, s, d = (r[f] for f in ('r_offset', 'r_info_type', 'r_info_sym', 'r_addend'))
        if p not in locs and p not in got:
            continue
        assert p not in seen
        seen.add(p)
        if p in got:
            role = got[p]
            assert t.read('.got', p, 8) == bytes(8)
            if role == 'memcpy':
                assert (k, d, dyn.get_symbol(s).name) == (6, 0, role)
            else:
                assert (k, s, d) == (8, 0, roles[role]) and d in t.frames
            links[role] = p
        else:
            ptr, size, line, col = struct.unpack('<QQII', t.read('.data.rel.ro', p, 24))
            assert (k, s, ptr, (line, col)) == (8, 0, 0, locs[p])
            assert t.read('.rodata', d, size).endswith(b'/serde_json/src/ser.rs')
        print('dynamic', hex(p), k, hex(d))
    assert seen == got.keys() | locs.keys()
    return {n: links | {(2022, 9): a, (2032, 9): a-24} for n, a in [(518, lev_add), (887, add)]}


def discover(t, g, reserve, iterator):
    pools = {518: [], 887: []}
    for a, frame in t.frames.items():
        n = frame['end']-a
        if n not in (367, (1881, 862)[g]):
            continue
        c = entry.calls(t, a)
        if n == 367:
            child = c.get(0x11d)
            if c.get(0x161) != reserve or child not in t.frames:
                continue
            if len(t.code(child)) != (1934, 1851)[g] or entry.calls(t, child).get(0x155) != iterator:
                continue
            nested = entry.calls(t, child)[(0x3fd, 0x3cd)[g]]
            role = 518
        else:
            if c.get((0x565, 0x300)[g]) != reserve:
                continue
            child = c[(0x4d7, 0x299)[g]]
            nested = entry.calls(t, child)[0x5a] if g else child
            role = 887
        assert nested in t.frames and 0x1400000 <= a < 0x559ac10
        print('candidate', role, hex(a), n, hex(child), hex(nested), entry.sha(t.code(a)))
        pools[role].append(a)
    assert len(pools[518]) == 2 and len(pools[887]) == 1+g
    return pools


def main():
    assert __debug__
    t = entry.Target()
    print('RE-006 #3915', entry.SHA)
    first, second = [entry.extract(Path('work/i90/serde-types-'+run)) for run in 'ab']
    assert first == second
    blob, offsets, records, counts = bytearray(), {}, {}, Counter()
    for g, (levels, orders, named, vacant, iterator) in enumerate(GROUPS):
        plans = bindings(t, g, named, vacant)
        pools = discover(t, g, plans[518]['do_reserve_and_handle'], iterator)
        for n, pair in [(518, levels), (887, orders)]:
            selected = set()
            for j, (a, caller) in enumerate(pair):
                sites = ((0xe7, 0x1b4), (0x11b, 0x1da))[g] if n == 518 else (0x1af,)
                assert all(entry.calls(t, caller)[i] == a for i in sites)
                print('caller', hex(caller), len(t.code(caller)), *map(hex, sites), 'to', hex(a))
                records[a] = r, old = entry.prior(t, entry.PROBE, a)
                raw, rows, cie, fde = first[n][j % len(first[n])]
                assert raw == old and len(old) == n and t.frames[a]['end'] == a+n
                assert [(i, k, d, 4) for i,k,d,_ in rows] == [
                    (x['offset'], x['kind'], x['addend'], x['width']) for x in r['relocations']]
                ref = t.code(a)
                hits = []
                for b in pools[n]:
                    out, proof = entry.place(a, raw, rows, plans[n], b)
                    bad = [i for i,(x,y) in enumerate(zip(out, ref, strict=True)) if x != y]
                    print('trial', hex(b), bad)
                    if not bad:
                        hits.append((b, out, proof))
                    else:
                        counts['wrong'] += 1
                (b, out, proof), = hits
                selected.add(b)
                print('RELA', *proof)
                counts['frames'] += entry.unwind(t, a, cie, fde)
                print('CIE', hex(t.frames[a]['cie']), cie.hex())
                for i in range(n):
                    entry.reject(entry.equal, entry.flip(out, i), ref)
                for bad in (out[:-1], out+b'\0'):
                    entry.reject(entry.equal, bad, ref)
                swapped = plans[n] | {(2022, 9): plans[n][2032, 9]}
                entry.reject(entry.equal, entry.place(a, raw, rows, swapped, b)[0], ref)
                entry.reject(entry.place, a, raw, [(rows[0][0], rows[0][1], -3, rows[0][3])]+rows[1:], plans[n], b)
                count = sum(x == y for x, y in zip(raw, ref, strict=True))
                counts.update(raw=count, flips=n, lengths=2, bad_location=1, bad_addend=1)
                counts.update(f'type{k}' for _,k,_,_ in rows)
                print(hex(a), hex(a+n), count, n, entry.sha(raw), entry.sha(out))
                offsets[a] = len(blob)
                blob.extend(out)
            assert selected == set(pools[n])
    print('totals', sorted(counts.items()), len(blob), entry.sha(blob))
    assert len(offsets) == 8 and len(blob) == 5620
    entry.HERE, entry.STARTS = HERE, list(offsets)
    if '--register' in sys.argv:
        assert HERE.parent == ITEMS.resolve()
        entry.registry(t, records, bytes(blob), offsets, True)
    elif '--prepare' in sys.argv:
        (HERE/'placed.bin').write_bytes(blob)
    else:
        entry.registry(t, records, bytes(blob), offsets, False)


if __name__ == '__main__':
    main()
