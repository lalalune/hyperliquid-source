"""RE-001 #3906. SetReferenceOracleConfig scalar-key sequence visitors in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import JSON, RESUME, SLOTS, imports, unwind



PAIR = 'alt_state_decode::votes::ReferenceOracleScalar, alt_state_decode::votes::UnvalidatedReferenceOracleConfigChange'
GROW, FREE, BUILD, VECTOR = 0x64e68f0, 0x64df4a0, 0x2da6f50, 0x277b650
SLOTS[GROW] = 0x43bbe90
CONTENT = 'content::SeqDeserializer<serde_json::error::Error>'
RMP = 'content::SeqDeserializer<rmp_serde::decode::Error>'
CASES = [
    (0x27f9290, 603, 0x1fdf0c0, 0x1fdf176, 0x21e70d0, 807, CONTENT,
     0x27f93e0, 0x27f93f0, 0x64272e8),
    (0x2809e10, 571, 0x2d922e0, 0x2d923d1, 0x1dc9cd0, 839, JSON,
     0x2809f40, 0x2809f50, 0x6421338),
    (0x28125e0, 617, 0x1fc2ab0, 0x1fc2b37, 0x21ea740, 1023, RMP,
     0x2812740, 0x2812750, 0x64272e8),
]


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    for src, pos, dst in [
        (0x1e11970, 0x1e11d15, 0x2d922e0), (0x1e11970, 0x1e128ad, 0x2d922e0),
        (0x213e700, 0x213eaee, 0x21285c0), (0x213e700, 0x213f61d, 0x21285c0),
        (0x21285c0, 0x2128610, 0x1fdf0c0), (0x21285c0, 0x2128677, 0x1fdf0c0),
        (0x21285c0, 0x21286c7, 0x1fdf0c0), (0x2181100, 0x21814da, 0x2121980),
        (0x2181100, 0x218208e, 0x2121980), (0x2121980, 0x21219c3, 0x1fc2ab0),
        (0x2121980, 0x2121a21, 0x1fc2ab0), (0x2121980, 0x2121a6c, 0x1fc2ab0),
        (0x1dc9cd0, 0x1dc9deb, 0x2831210), (0x1dc9cd0, 0x1dc9eb4, 0x1ecafc0),
        (0x21e70d0, 0x21e720b, 0x2001d60), (0x21e70d0, 0x21e7277, 0x2062270),
        (0x21ea740, 0x21ea8a7, 0x1ff8980), (0x21ea740, 0x21ea927, 0x2100f20)
    ]:
        edge(t, src, pos, dst)
        print('edge', hex(src), hex(pos), hex(dst))
    vote = b'struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements'
    change = b'struct UnvalidatedReferenceOracleConfigChange with 5 elements'
    for start, site, descriptor, label in [
        (0x1e11970, 0x1e126d2, 0x6422798, vote), (0x213e700, 0x213ece7, 0x642bdd8, vote),
        (0x1ecafc0, 0x1ecb7e3, 0x64222b8, change), (0x2062270, 0x206238a, 0x642b818, change),
        (0x2181100, 0x2181716, 0x642bdd8, vote), (0x2100f20, 0x210104c, 0x642b818, change)
    ]:
        assert start <= site < t.fde[start] and lea(t, site) == descriptor
        assert t.read(descriptor+8, 8) == struct.pack('<Q', len(label))
        assert t.read(t.rel[descriptor], len(label)) == label
        print('label', hex(site), hex(descriptor), hex(t.rel[descriptor]), label)

    for addr, text in [(0x643ae70, b'usdtUsdcPx'), (0x643ae80, b'nativePx')]:
        assert t.read(addr+8, 8) == struct.pack('<Q', len(text))
        assert t.read(t.rel[addr], len(text)) == text
        print('variant', hex(addr), hex(t.rel[addr]), text)
    assert t.read(0x5f7454, 13) == b'duplicate key'
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]

    objects.extend(c.Obj(p) for p in args.deps.glob('map_rows_bin-*.alt_state_decode-*.rcgu.o.rcgu.o'))

    def data_section(owner, sym):
        if sym['st_shndx'] == 'SHN_UNDEF':
            [(owner, sym)] = [(o, item) for o in objects for item in (o.st.get_symbol_by_name(sym.name) or [])
                              if isinstance(item['st_shndx'], int)]
        assert sym['st_value'] == 0
        return owner, sym['st_shndx']

    def resolve(owner, sym):
        # Resolve section-local copies first, and undefined references by exact
        # symbol including ThinLTO suffix. A short demangled name is ambiguous.
        section = sym['st_shndx']
        if section == 'SHN_UNDEF':
            [result] = [(o, f) for o in objects for f in o.funcs if f[0] == sym.name]
        else:
            [result] = [(owner, f) for f in owner.funcs
                        if (f[3], f[4]) == (section, sym['st_value'])]
        return result

    def compare(a, n, contains, selected=None):
        assert frames[a]['end'] == t.fde[a] == a + n
        if selected is None:
            [selected] = [(o, f) for o in objects for f in o.funcs
                          if len(f[1]) == n and contains in f[0] and 'UnvalidatedReferenceOracleConfigChange' in f[0]]
        obj, fn = selected
        assert len(fn[1]) == n and contains in fn[0]
        name = c.demangle([fn[0]])[0]
        target = t.read(a, n)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        assert not bad
        rel = c.rows_for(fn)
        result = c.byte_progress.compare(fn[1], target, rel)
        assert result['relocation_qualified']
        frame = frames[a]
        eh = unwind(t, obj, fn, frame) if frame['lsda'] else frame_check(t, frame, obj, fn)
        print(hex(a), hex(a+n), name)
        print('source', sha(fn[1]), 'target', sha(target))
        print('raw', result['raw_equal_bytes'], 'non-reloc', result['equal_non_relocation_bytes'])
        fields = []
        for r in rel:
            off = r['offset']
            delta = struct.unpack_from('<i', target, off)[0]
            fields.append(f"{off}:{r['type']}:{r['addend']}:{delta}")
        print('offset:type:addend:linked_i32', *fields)
        print('CFI', eh['cfi_hex'], 'LSDA', eh.get('lsda_hex', 'absent'))
        return obj, fn, name, target, rel, result, eh, counts, literals

    selected = {}

    def follow(owner, fn, body, addr, dest, n, tag):
        off = [off for off, _, _, add in fn[2]
               if addr + off - add + struct.unpack_from('<i', body, off)[0] == dest]
        assert off
        for pos in off:
            [sym] = [sym for i, k, sym, add in fn[2] if i == pos and k == 4 and add == -4]
            actual = resolve(owner, sym)
            if dest in selected:
                assert actual == selected[dest]
            else:
                selected[dest] = actual
                compare(dest, n, tag, actual)
        return actual

    rows, bodies = [], bytearray()

    def miss(owner, fn, a, dst, tag):
        [sym] = [sym for off, k, sym, add in fn[2] if k == 4 and add == -4 and
                 a + off + 4 + struct.unpack('<i', t.read(a+off, 4))[0] == dst]
        _, other = resolve(owner, sym)
        assert tag in other[0]
        expected = t.read(dst, t.fde[dst]-dst)
        assert len(other[1]) != len(expected)
        print('unmatched', hex(dst), tag, 'source', len(other[1]), sha(other[1]),
              'target', len(expected), sha(expected))

    for a, n, caller, site, seed, length, access, stride, branch, vt in CASES:
        edge(t, caller, site, a)
        obj, fn, name, target, rel, result, eh, counts, literals = compare(a, n, 'visit_seq')
        assert PAIR in name and access in name and b'duplicate key' in literals

        assert t.read(stride, 4) == bytes.fromhex('4983c638')
        assert t.read(branch-3, 5) == bytes.fromhex('4885f67eee') and branch+2-18 == stride
        if access != JSON:
            cap = (1 << 20) // 56
            assert t.read(a+0x26, 7) == bytes.fromhex('4881fa') + struct.pack('<I', cap)
        want = [] if access == JSON else [0x64df480, 0x64df498]
        custom = 0x18bdb30 if access == RMP else 0x2e322d0
        want += [seed, GROW, FREE, FREE, BUILD, 0x5f7454, custom,
                 FREE, VECTOR, RESUME, VECTOR, RESUME]
        bound = bindings(t, obj, fn, a, target, want)
        for dst in [GROW, seed, BUILD, VECTOR]:
            assert PAIR in bound[want.index(dst)]['symbol']
        for r in bound:
            if r['destination'] == hex(FREE):
                assert r['symbol'] == '_rjem_sdallocx'
        grow = resolve(obj, fn[2][want.index(GROW)][2])
        compare(SLOTS[GROW], 100, 'grow_one', grow)
        own, f = follow(obj, fn, target, a, VECTOR, 120, 'drop_in_place')
        bindings(t, own, f, VECTOR, t.read(VECTOR, 120), [FREE, FREE])
        if access == RMP:
            follow(obj, fn, target, a, custom, 122, 'custom')
        else:
            miss(obj, fn, a, custom, 'custom')
        miss(obj, fn, a, BUILD, 'build')
        own, elem = follow(obj, fn, target, a, seed, length, 'next_element_seed')
        reader = t.read(seed, length)
        if access == JSON:
            miss(own, elem, seed, 0x1d75420, 'peek_error')
            key, size, val = 0x2831210, 638, 0x1ecafc0
            variants = [(0x1e22b00, 331), (0x1deb250, 442)]
        elif access == CONTENT:
            key, size, val = 0x2001d60, 805, 0x2062270
            visitor, width = 0x2749cc0, 245
            variants = [(0x1fa6440, 728)]
        else:
            key, size, val = 0x1ff8980, 1072, 0x2100f20
            visitor, width = 0x2749dc0, 341
            variants = [(0x1f9e2f0, 873)]
        miss(own, elem, seed, val, 'deserialize')
        key_obj, key_fn = follow(own, elem, reader, seed, key, size, 'deserialize_enum')
        assert 'ReferenceOracleScalar' in key_fn[0]
        if access != JSON:
            key_obj, key_fn = follow(key_obj, key_fn, t.read(key, size), key,
                                     visitor, width, 'visit_enum')
            key, size = visitor, width
        for dest, width in variants:
            vo, vf = follow(key_obj, key_fn, t.read(key, size), key, dest, width, 'variant_seed')
            assert 'ReferenceOracleScalar' in vf[0]
            [(vo, sec)] = {data_section(vo, sym) for pos, k, sym, add in vf[2]
                     if k == 2 and dest + pos - add +
                     struct.unpack('<i', t.read(dest+pos, 4))[0] == 0x643ae70}
            assert vo.bytes(sec) == t.read(0x643ae70, 32)
            assert set(vo.relocs[sec]) == {0, 16}
            for slot, (kind, sym, add) in vo.relocs[sec].items():
                assert kind == 1 and add == 0
                lit, section = data_section(vo, sym)
                text = lit.bytes(section)
                assert len(text) == (10 if slot == 0 else 8)
                assert text == t.read(t.rel[0x643ae70+slot], len(text))
            print('key table', hex(dest), '0x643ae70')
        tables = [sym['st_shndx'] for pos, k, sym, add in elem[2]
                  if k == 2 and seed + pos - add + struct.unpack_from('<i', reader, pos)[0] == vt]
        assert len(tables) == (3 if access == JSON else 2) and len(set(tables)) == 1
        table = tables[0]
        assert own.bytes(table) == t.read(vt, 32) == struct.pack('<4Q', 0, 0, 1, 0)
        [(pos, (kind, method, add))] = own.relocs[table].items()
        assert (pos, kind, add, t.rel[vt+24]) == (24, 1, 0, 0x26a13d0)
        method_fn = resolve(own, method)
        assert b'a tuple of size 2' in compare(0x26a13d0, 25, 'TupleVisitor', method_fn)[-1]
        print('tuple table', hex(vt), 'slot +24', hex(t.rel[vt+24]))
        for shifted in (a-1, a+1):
            assert not c.byte_progress.compare(fn[1], t.read(shifted, n), rel)['relocation_qualified']
        probes = [0, stride+3-a, branch-a, len(target)-5]
        if access != JSON:
            probes.append(0x29)
        for off in probes:
            corrupt = bytearray(target)
            corrupt[off] ^= 1
            assert not c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']
        for r in rel:
            corrupt = bytearray(target)
            corrupt[r['offset']] ^= 1
            assert c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']
            try:
                bindings(t, obj, fn, a, corrupt, want)
            except AssertionError:
                continue
            raise AssertionError('redirected field accepted')
        print('rejected', len(probes), 'byte changes and', len(rel), 'redirections')
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol='SetReferenceOracleConfig scalar map SmallMap::visit_seq ' + access,
                         body_sha256=sha(fn[1]), target_body_sha256=sha(target), offset=len(bodies),
                         raw_equal_bytes=result['raw_equal_bytes'], comparison=result,
                         operands=dict(counts), relocations=bound, unwind=eh))
        bodies.extend(fn[1])
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows), bytes_total=len(bodies),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), unique_bodies=len({w["body_sha256"] for w in rows}), windows=rows)
    for file, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            assert (HERE / file).read_bytes() == data
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
