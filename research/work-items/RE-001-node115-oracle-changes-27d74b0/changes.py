"""RE-001 #3906. SetReferenceOracleConfig string-key sequence visitors in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import JSON, RESUME, SLOTS, imports, unwind


PAIR = 'alloc::string::String, alt_state_decode::votes::UnvalidatedReferenceOracleConfigChange'
GROW, FREE, BUILD = 0x64e65a8, 0x64df4a0, 0x2da2310
SLOTS[GROW] = 0x43bc2f0
ROW, VECTOR, CUSTOM = 0x277ade0, 0x277b800, 0x2e322d0
CONTENT = 'content::SeqDeserializer<serde_json::error::Error>'
CASES = [
    (0x27d1260, 733, 0x1fda8d0, 0x1fda985, 0x21f1440, 921, CONTENT,
     0x27d1430, 0x27d1452, 0x64272a8),
    (0x27d74b0, 675, 0x2d8eb70, 0x2d8ec61, 0x1de0150, 1026, JSON,
     0x27d7640, 0x27d7662, 0x6421cf8),
]


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    for src, pos, dst in [
        (0x1e11970, 0x1e11dec, 0x2d8eb70), (0x1e11970, 0x1e1256d, 0x2d8eb70),
        (0x213e700, 0x213ebde, 0x2125830), (0x213e700, 0x213f54a, 0x2125830),
        (0x2125830, 0x2125880, 0x1fda8d0), (0x2125830, 0x21258e7, 0x1fda8d0),
        (0x2125830, 0x2125937, 0x1fda8d0), (0x2d8eb70, 0x2d8eda5, 0x27c7dd0),
        (0x1de0150, 0x1de0273, 0x1e41b20), (0x1de0150, 0x1de03a2, 0x1ecafc0),
        (0x21f1440, 0x21f157c, 0x211eb80), (0x21f1440, 0x21f1614, 0x2062270)
    ]:
        edge(t, src, pos, dst)
        print('edge', hex(src), hex(pos), hex(dst))
    vote = b'struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements'
    change = b'struct UnvalidatedReferenceOracleConfigChange with 5 elements'
    for start, site, descriptor, label in [
        (0x1e11970, 0x1e126d2, 0x6422798, vote), (0x213e700, 0x213ece7, 0x642bdd8, vote),
        (0x1ecafc0, 0x1ecb7e3, 0x64222b8, change), (0x2062270, 0x206238a, 0x642b818, change)
    ]:
        if not (start <= site < t.fde[start] and lea(t, site) == descriptor):
            raise AssertionError()
        if not (t.read(descriptor+8, 8) == struct.pack('<Q', len(label))):
            raise AssertionError()
        if not (t.read(t.rel[descriptor], len(label)) == label):
            raise AssertionError()
        print('label', hex(site), hex(descriptor), hex(t.rel[descriptor]), label)
    cap = (1 << 20) // 72
    if not (t.read(0x27d1286, 7) == bytes.fromhex('4881fa') + struct.pack('<I', cap)):
        raise AssertionError()
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]

    objects.extend(c.Obj(p) for p in args.deps.glob('map_rows_bin-*.alt_state_decode-*.rcgu.o.rcgu.o'))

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
        if not (frames[a]['end'] == t.fde[a] == a + n):
            raise AssertionError()
        if selected is None:
            [selected] = [(o, f) for o in objects for f in o.funcs
                          if len(f[1]) == n and contains in f[0] and 'UnvalidatedReferenceOracleConfigChange' in f[0]]
        obj, fn = selected
        if not (len(fn[1]) == n and contains in fn[0]):
            raise AssertionError()
        name = c.demangle([fn[0]])[0]
        target = t.read(a, n)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad):
            raise AssertionError()
        rel = c.rows_for(fn)
        result = c.byte_progress.compare(fn[1], target, rel)
        if not (result['relocation_qualified']):
            raise AssertionError()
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
        if not (off):
            raise AssertionError()
        for pos in off:
            [sym] = [sym for i, k, sym, add in fn[2] if i == pos and k == 4 and add == -4]
            actual = resolve(owner, sym)
            if dest in selected:
                if not (actual == selected[dest]):
                    raise AssertionError()
            else:
                selected[dest] = actual
                compare(dest, n, tag, actual)
        return actual

    rows, bodies = [], bytearray()

    def miss(owner, fn, a, dst, tag):
        [sym] = [sym for off, k, sym, add in fn[2] if k == 4 and add == -4 and
                 a + off + 4 + struct.unpack('<i', t.read(a+off, 4))[0] == dst]
        _, other = resolve(owner, sym)
        if not (tag in other[0]):
            raise AssertionError()
        expected = t.read(dst, t.fde[dst]-dst)
        if not (len(other[1]) != len(expected)):
            raise AssertionError()
        print('unmatched', hex(dst), tag, 'source', len(other[1]), sha(other[1]),
              'target', len(expected), sha(expected))

    for a, n, caller, site, seed, length, access, stride, branch, vt in CASES:
        edge(t, caller, site, a)
        obj, fn, name, target, rel, result, eh, counts, literals = compare(a, n, 'visit_seq')
        if not (PAIR in name and access in name and b'duplicate key' in literals):
            raise AssertionError()
        if not (t.read(stride, 4) == bytes.fromhex('4983c648')):
            raise AssertionError()
        if not (t.read(branch-3, 5) == bytes.fromhex('4885f67edc') and branch+2-36 == stride):
            raise AssertionError()
        want = [0x64df480, 0x64df498] if access == CONTENT else []
        want += [GROW, seed, FREE, FREE, BUILD, 0x5f7454, CUSTOM,
                 ROW, VECTOR, RESUME, VECTOR, RESUME]
        bound = bindings(t, obj, fn, a, target, want)
        for dst in [GROW, seed, BUILD, ROW, VECTOR]:
            if not (PAIR in bound[want.index(dst)]['symbol']):
                raise AssertionError()
        for r in bound:
            if r['destination'] == hex(FREE):
                if not (r['symbol'] == '_rjem_sdallocx'):
                    raise AssertionError()
        grow = resolve(obj, fn[2][want.index(GROW)][2])
        compare(SLOTS[GROW], 100, 'grow_one', grow)
        for dst, size in [(ROW, 53), (VECTOR, 144)]:
            own, f = follow(obj, fn, target, a, dst, size, 'drop_in_place')
            bindings(t, own, f, dst, t.read(dst, size), [FREE, FREE])
        follow(obj, fn, target, a, CUSTOM, 123, 'custom')
        miss(obj, fn, a, BUILD, 'build')
        own, elem = follow(obj, fn, target, a, seed, length, 'next_element_seed')
        reader = t.read(seed, length)
        follow(own, elem, reader, seed, 0x2cf1300, 82, 'invalid_length')
        if access == JSON:
            miss(own, elem, seed, 0x1ecafc0, 'deserialize')
            miss(own, elem, seed, 0x1d75420, 'peek_error')
            calls = [(0x1e41b20, 352, 'deserialize'), (0x1dbe700, 303, 'has_next_element'),
                     (0x1d77cf0, 256, 'end_seq'), (0x1da38d0, 53, 'drop_in_place')]
        else:
            miss(own, elem, seed, 0x2062270, 'deserialize')
            miss(own, elem, seed, 0x211eb80, 'deserialize')
            calls = [(0x282a5e0, 172, 'drop'), (0x21df140, 100, 'invalid_type'),
                     (0x21d77c0, 53, 'drop_in_place')]
        for dest, size, tag in calls:
            follow(own, elem, reader, seed, dest, size, tag)
        tables = [sym['st_shndx'] for pos, k, sym, add in elem[2]
                  if k == 2 and seed + pos - add + struct.unpack_from('<i', reader, pos)[0] == vt]
        if not (len(tables) == 3 and len(set(tables)) == 1):
            raise AssertionError()
        table = tables[0]
        if not (own.bytes(table) == t.read(vt, 32) == struct.pack('<4Q', 0, 0, 1, 0)):
            raise AssertionError()
        [(pos, (kind, method, add))] = own.relocs[table].items()
        if not ((pos, kind, add, t.rel[vt+24]) == (24, 1, 0, 0x26a13d0)):
            raise AssertionError()
        method_fn = resolve(own, method)
        if not (b'a tuple of size 2' in compare(0x26a13d0, 25, 'TupleVisitor', method_fn)[-1]):
            raise AssertionError()
        print('tuple table', hex(vt), 'slot +24', hex(t.rel[vt+24]))
        for shifted in (a-1, a+1):
            if not (not c.byte_progress.compare(fn[1], t.read(shifted, n), rel)['relocation_qualified']):
                raise AssertionError()
        probes = [0, stride+3-a, branch-a, len(target)-5]
        if access == CONTENT:
            probes.append(0x27d1289-a)
        for off in probes:
            corrupt = bytearray(target)
            corrupt[off] ^= 1
            if not (not c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']):
                raise AssertionError()
        for r in rel:
            corrupt = bytearray(target)
            corrupt[r['offset']] ^= 1
            if not (c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                bindings(t, obj, fn, a, corrupt, want)
            except AssertionError:
                continue
            raise AssertionError('redirected field accepted')
        print('rejected', len(probes), 'byte changes and', len(rel), 'redirections')
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol='SetReferenceOracleConfig string map SmallMap::visit_seq ' + access,
                         body_sha256=sha(fn[1]), target_body_sha256=sha(target), offset=len(bodies),
                         raw_equal_bytes=result['raw_equal_bytes'], comparison=result,
                         operands=dict(counts), relocations=bound, unwind=eh))
        bodies.extend(fn[1])
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows), bytes_total=len(bodies),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), unique_bodies=len({w["body_sha256"] for w in rows}), windows=rows)
    for file, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            if not ((HERE / file).read_bytes() == data):
                raise AssertionError()
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
