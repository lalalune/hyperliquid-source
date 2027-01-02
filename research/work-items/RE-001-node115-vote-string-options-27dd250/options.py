"""RE-001 #3906. VoteGlobalAction optional-string sequence visitors in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import JSON, RESUME, SLOTS, imports, unwind



PAIR = 'alloc::string::String, core::option::Option<alloc::string::String>'
ROW, VECTOR, CUSTOM, FREE = 0x277c0d0, 0x277d7d0, 0x2e322d0, 0x64df4a0
SLOTS.update({0x64e6528: 0x43bc3d0, 0x64e6670: 0x43bc3d0})
CASES = [
    (0x27dd250, 0x2d67a00, 0x2d67af1, 0x1dcc7f0, 0x6421738, 0x22a5e00, 0x64e6528, 0x2dacee0),
    (0x27fac30, 0x2d98c00, 0x2d98cf1, 0x1de3940, 0x64212b8, 0x22a7380, 0x64e6670, 0x2da67e0),
]


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    edge(t, 0x2943460, 0x2943548, 0x1df0720)
    edge(t, 0x1df0720, 0x1df07cf, 0x287e450)
    if not (lea(t, 0x287e86b) == 0x643f1a8 and t.read(0x287e872, 5) == bytes.fromhex('b972000000')):
        raise AssertionError()
    if not (t.read(0x294355d, 5) == bytes.fromhex('83f872757a')):
        raise AssertionError()
    if not (lea(t, 0x29435de) == 0x5fe344):
        raise AssertionError()
    if not (t.read(0x29435e5, 9) == bytes.fromhex('486304814801c8ffe0')):
        raise AssertionError()
    for i, tag, arm, dispatcher in [(100, b'ggg', 0x2944c0e, 0x2d98c00),
                                    (102, b'iii', 0x29439f3, 0x2d67a00),
                                    (109, b'ppp', 0x29437ce, 0x2d67a00)]:
        # Independent of table order, check the literal XOR/OR tests
        # and follow the conditional branch to the discriminant store.
        test = {100: 0x287e70a, 102: 0x287e73c, 109: 0x287e7eb}[i]
        code = (bytes.fromhex('0fb70e81f1') + tag[:2] + bytes.fromhex('00000fb67e0283f7')
                + tag[2:] + bytes.fromhex('6609cf0f84'))
        if not (t.read(test-3, len(code)) == code):
            raise AssertionError()
        store = test + 22 + struct.unpack('<i', t.read(test+18, 4))[0]
        if not (0x287e450 <= store < t.fde[0x287e450]):
            raise AssertionError()
        if not (t.read(store, 4) == bytes.fromhex('c64001') + bytes([i])):
            raise AssertionError()
        print('tag test', hex(test), 'store', hex(store), i)
        slot = 0x643f1a8 + 16*i
        if not (t.read(slot+8, 8) == struct.pack('<Q', 3)):
            raise AssertionError()
        if not (t.read(t.rel[slot], 3) == tag):
            raise AssertionError()
        if not (0x5fe344 + struct.unpack('<i', t.read(0x5fe344+4*i, 4))[0] == arm):
            raise AssertionError()
        edge(t, 0x2943460, arm+5, dispatcher)
        print('index', i, tag, hex(slot), hex(arm), hex(arm+5), hex(dispatcher))
    edge(t, 0x2943460, 0x2944c84, 0x1e11970)
    label = b'struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements'
    if not (t.read(t.rel[lea(t, 0x1e126d2)], len(label)) == label):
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
                          if len(f[1]) == n and contains in f[0] and 'MapVisitor' in f[0]]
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


    n = 614
    for a, caller, site, seed, vt, opt, grow, build in CASES:
        edge(t, caller, site, a)
        edge(t, a, a+0xb8, seed)
        edge(t, a, a+0x1d6, build)
        edge(t, seed, seed+0x206, opt)
        edge(t, opt, opt+0xe5, 0x1e41b20)
        edge(t, opt, opt+0x13d, 0x1d77b20)
        obj, fn, name, target, rel, result, eh, counts, literals = compare(a, n, 'visit_seq')
        if not (PAIR in name and JSON in name and b'duplicate key' in literals):
            raise AssertionError()
        if not (t.read(a+0x160, 4) == bytes.fromhex('4983c630')):
            raise AssertionError()
        if not (t.read(a+0x16d, 5) == bytes.fromhex('4885f67409')):
            raise AssertionError()
        if not (t.read(a+0x17f, 5) == bytes.fromhex('4885f67edc')):
            raise AssertionError()
        want = [seed, grow, FREE, FREE, build, 0x5f7454, CUSTOM, ROW, VECTOR,
                RESUME, VECTOR, RESUME]
        bound = bindings(t, obj, fn, a, target, want)
        for dst in [grow, seed, build, ROW, VECTOR]:
            if not (PAIR in bound[want.index(dst)]['symbol']):
                raise AssertionError()
        for field in bound:
            if field['destination'] == hex(FREE):
                if not (field['symbol'] == '_rjem_sdallocx'):
                    raise AssertionError()
        compare(SLOTS[grow], 100, 'grow_one', resolve(obj, fn[2][1][2]))
        for dst, size in [(ROW, 53), (VECTOR, 144)]:
            own, f = follow(obj, fn, target, a, dst, size, 'drop_in_place')
            bindings(t, own, f, dst, t.read(dst, size), [FREE, FREE])
        follow(obj, fn, target, a, CUSTOM, 123, 'custom')
        miss(obj, fn, a, build, 'build')
        own, elem = follow(obj, fn, target, a, seed, 919, 'next_element_seed')
        reader = t.read(seed, 919)
        miss(own, elem, seed, opt, 'Option')
        miss(own, elem, seed, 0x1d75420, 'peek_error')
        for dst, size, tag in [(0x1e41b20, 352, 'deserialize'), (0x1dbe700, 303, 'has_next_element'),
                               (0x1d77cf0, 256, 'end_seq'), (0x2cf1300, 82, 'invalid_length')]:
            follow(own, elem, reader, seed, dst, size, tag)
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

        other = CASES[1][0] if a == CASES[0][0] else CASES[0][0]
        swapped = t.read(other, n)
        if not (c.byte_progress.compare(fn[1], swapped, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            bindings(t, obj, fn, a, swapped, want)
        except AssertionError:
            print('rejected exchanged visitor', hex(other), 'at', hex(a))
        else:
            raise AssertionError('exchanged visitor accepted')
        probes = [0, 0x163, 0x170, 0x182, n-5]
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
                         symbol='Vote optional-string map SmallMap::visit_seq ' + JSON,
                         body_sha256=sha(fn[1]), target_body_sha256=sha(target), offset=0,
                         raw_equal_bytes=result['raw_equal_bytes'], comparison=result,
                         operands=dict(counts), relocations=bound, unwind=eh))

        if not bodies:
            bodies.extend(fn[1])
        if not (bodies == fn[1]):
            raise AssertionError()
    left, right = rows
    if not (left['target_body_sha256'] != right['target_body_sha256']):
        raise AssertionError()
    if not ([i for i, (x, y) in enumerate(zip(left['relocations'], right['relocations'], strict=True))
            if x['destination'] != y['destination']] == [0, 1, 4]):
        raise AssertionError()
    print('one source body', len(bodies), 'two separately checked target extents')
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows), bytes_total=sum(w["end"]-w["start"] for w in rows),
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
