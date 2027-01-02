"""RE-001 #3906. Hyperliquidity spot range sequence readers in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import ARRAY, BYTE, JSON, RESUME, SLOTS, imports, unwind

PAIR = 'alt_state_decode::exch::Spot, map_rows::Entry'
GROW, BUILD, VECTOR = 0x64e6930, 0x2da7d40, 0x2777c60
SLOTS[GROW] = 0x43bbc60
# Extent, call, format, element, preallocation immediate, signed cleanup branch.
CASES = {
    0x27f36d0: (703, 0x1923633, ARRAY, 0x18caef0, 0x27f36f2, 0x27f38e0),
    0x280c9a0: (724, 0x1923948, BYTE, 0x2648420, 0x280c9ca, 0x280cbc0),
}


def targets(fmt, reader):
    free, err = 0x64df4a0, 0x64df498
    head = [0x64df480] + ([err] if fmt == BYTE else [])
    head += [reader, GROW, BUILD, free, free, 0x5f7454, 0x18bdb30]
    head += [0x642e2b8, 0x64df520] if fmt == BYTE else [err]
    return head + [free, VECTOR, RESUME, VECTOR, RESUME]


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    for parent, calls, site, child in [
        (0x1a5d780, (0x1a5da73, 0x1a5e019), 0x1a5e53c, 0x1923450),
        (0x1eeb790, (0x1eebb21, 0x1eebc5c), 0x1eebf29, 0x2d88950),
    ]:
        for call in calls:
            edge(t, parent, call, child)
        text = b'spot_to_rangeensure_order_bucket_guardstruct Hyperliquidity with 2 elements'
        if not (parent < site < t.fde[parent]):
            raise AssertionError()
        if not (t.read(lea(t, site), len(text)) == text):
            raise AssertionError()
        print(hex(parent), *map(hex, calls), hex(child), hex(site), text)
    edge(t, 0x1923450, 0x1923633, 0x27f36d0)
    edge(t, 0x18caef0, 0x18cb347, 0x181b7d0)
    edge(t, 0x2d88950, 0x2d88a41, 0x2803960)
    edge(t, 0x2803960, 0x28039e3, 0x1de8960)
    edge(t, 0x1de8960, 0x1de8b2a, 0x22a83b0)
    edge(t, 0x22a83b0, 0x22a84b8, 0x1f88db0)
    for site, text in [(0x22a849a, b'Range'), (0x1f88e7e, b'order_sz'),
                       (0x1f8933b, b'pointsstruct Range with 2 elements')]:
        if not (t.read(lea(t, site), len(text)) == text):
            raise AssertionError()
        print(hex(site), hex(lea(t, site)), text)
    edge(t, 0x2803960, 0x2803ac6, BUILD)
    if not (t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]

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
                          if len(f[1]) == n and contains in f[0] and ('Entry' in f[0] or 'Range' in f[0])]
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

    helpers = {}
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
                helpers[dest] = compare(dest, n, tag, actual)[2]
        return actual

    [builder] = [f for o in objects for f in o.funcs
                 if 'Entry' in f[0] and 'build' in f[0] and 'small_map::build::build::<' + PAIR + '>' == c.demangle([f[0]])[0]]
    if not (len(builder[1]) != t.fde[BUILD]-BUILD):
        raise AssertionError()
    print('unmatched builder source', len(builder[1]), sha(builder[1]),
          'target', t.fde[BUILD]-BUILD, sha(t.read(BUILD, t.fde[BUILD]-BUILD)))
    compare(0x1f88db0, 2381, 'deserialize_struct')
    [other] = [f for o in objects for f in o.funcs if 'MapVisitor' in f[0]
               and 'Entry' in f[0] and 'visit_seq' in f[0] and JSON in c.demangle([f[0]])[0]]
    if not (len(other[1]) != t.fde[0x2803960] - 0x2803960):
        raise AssertionError()
    print('unmatched JSON visitor source', len(other[1]), sha(other[1]),
          'target', 531, sha(t.read(0x2803960, 531)))
    caller = 0x1923450
    rows, bodies = [], bytearray()
    for a, (size, site, fmt, reader, cap, branch) in CASES.items():
        edge(t, caller, site, a)
        if not (t.read(cap, 4) == struct.pack('<I', (1 << 20)//40)):
            raise AssertionError()
        if not (t.read(branch-16, 4) == bytes.fromhex('4983c628')):
            raise AssertionError()
        if not (t.read(branch-3, 18) == bytes.fromhex('4885c07eee498b3e48c1e003488d344031d2')):
            raise AssertionError()
        obj, fn, name, target, rel, result, eh, counts, literals = compare(a, size, 'visit_seq')
        if not (fmt in name and PAIR in name and b'duplicate key' in literals):
            raise AssertionError()
        want = targets(fmt, reader)
        bound = bindings(t, obj, fn, a, target, want)
        for dst in (reader, GROW, BUILD, VECTOR):
            if not (PAIR in bound[want.index(dst)]['symbol']):
                raise AssertionError()
        vec, drop = follow(obj, fn, target, a, VECTOR, 132, 'drop_in_place')
        bindings(t, vec, drop, VECTOR, t.read(VECTOR, 132), [0x64df4a0]*2)
        if fmt == ARRAY:
            own, elem = follow(obj, fn, target, a, reader, 2468, 'any_inner')
            follow(own, elem, t.read(reader, 2468), reader, 0x181b7d0, 339, 'TupleVisitor')
        else:
            own, elem = follow(obj, fn, target, a, reader, 125, 'TupleVisitor')
            vt = 0x6435ab0
            table = elem[2][0][2]['st_shndx']
            if not (own.bytes(table) == t.read(vt, 32) == struct.pack('<4Q', 0, 0, 1, 0)):
                raise AssertionError()
            [(pos, (kind, method, add))] = own.relocs[table].items()
            if not ((pos, kind, add, t.rel[vt+24]) == (24, 1, 0, 0x26a13d0)):
                raise AssertionError()
            owner, form = resolve(own, method)
            if not (t.read(lea(t, 0x26a13db), 17) == b'a tuple of size 2'):
                raise AssertionError()
            if not (b'a tuple of size 2' in c.operand_check(t, owner, form, 0x26a13d0)[2]):
                raise AssertionError()
            if not (c.byte_progress.compare(form[1], t.read(0x26a13d0, 25),
                                           c.rows_for(form))['relocation_qualified']):
                raise AssertionError()
            # Same machine code, different expected-type formatter. This is a
            # real counterexample to choosing a helper by masked bytes alone.
            [wrong] = [f for f in own.funcs if 'MapVisitor' in f[0] and 'visit_u8' in f[0]
                       and 'Entry' in f[0] and f[1] == elem[1]]
            wrong_table = wrong[2][0][2]['st_shndx']
            if not (wrong_table != table and own.bytes(wrong_table) == own.bytes(table)):
                raise AssertionError()
            [(off, (kind, alt, add))] = own.relocs[wrong_table].items()
            if not ((off, kind, add) == (24, 1, 0)):
                raise AssertionError()
            alt_obj, alt_fn = resolve(own, alt)
            if not (not c.byte_progress.compare(alt_fn[1], t.read(0x26a13d0, 25),
                                               c.rows_for(alt_fn))['relocation_qualified']):
                raise AssertionError()
            lit = alt_fn[2][0][2]['st_shndx']
            if not (alt_obj.bytes(lit) == b'a map or a sequence of tuples'):
                raise AssertionError()
            print('identical map rejection bytes, wrong formatter', alt_obj.bytes(lit))
            print('tuple table', hex(vt), 'slot 24', hex(t.rel[vt+24]))
        for off in (0, cap-a, branch-a, len(target)-5):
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
        print('rejected 4 byte changes and', len(rel), 'redirections')
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol='SmallMap<Spot, Option<Range>>::visit_seq ' + fmt,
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
