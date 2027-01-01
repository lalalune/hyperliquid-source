"""RE-001 #3906. ReferenceOracle ktm JSON sequence visitor in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import JSON, RESUME, SLOTS, imports, unwind

PAIR = 'alt_state_decode::oracle_hip3::ReferenceOracleKey, map_rows::Entry'
GROW, FREE, PANIC = 0x64e6988, 0x64df4a0, 0x64df4c0
SLOTS[GROW] = 0x43bc2f0
READER, TREE, BUILD = 0x1ddc950, 0x2470ac0, 0x2d9f270
ROW, ALT, VECTOR = 0x2306500, 0x277cc50, 0x277dc20


def key_frame(t, obj, fn, frame):
    # Associate the source LSDA by the FDE's two actual relocations.
    [(i, pos)] = [(i, off) for i, s in enumerate(obj.sections) if s.name == '.eh_frame'
                  for off, (k, sym, add) in obj.relocs[i].items()
                  if k == 2 and sym['st_shndx'] == fn[3] and add == fn[4]]
    k, sym, add = obj.relocs[i][pos + 9]
    assert k == 2 and add == 0
    j = sym['st_shndx']
    assert obj.sections[j].name.startswith('.gcc_except_table') and not obj.relocs[j]
    lsda = obj.bytes(j)
    assert t.read(frame['lsda'], len(lsda)) == lsda
    eh = obj.bytes(i)
    n = struct.unpack_from('<I', eh, pos - 8)[0] + 4
    m = int.from_bytes(t.read(frame['fde'], 4), 'little') + 4
    assert eh[pos+4:pos+9] == t.read(frame['fde'] + 12, 5) == struct.pack('<IB', len(fn[1]), 4)
    code = eh[pos+13:pos-8+n]
    target = t.read(frame['fde'] + 21, m - 21)
    print('key reader CFI source', code.hex(), 'target', target.hex())
    assert target == code + bytes(4)
    return dict(frame, lsda_hex=lsda.hex(), cfi_hex=target.hex(), extra_source_nops=n-m)


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    caller, site, a = 0x2d79780, 0x2d79871, 0x27f7890
    for pos in (0x1f059af, 0x1f05ad0):
        edge(t, 0x1f053d0, pos, caller)
    label = b'ktmutlrocstruct ReferenceOracle with 4 elements'
    for pos in (0x1f05d05, 0x1f06d25):
        assert lea(t, pos) == 0x5d4fe8 and t.read(0x5d4fe8, len(label)) == label
    print(hex(caller), hex(site), label)
    edge(t, caller, site, a)
    edge(t, a, 0x27f7944, READER)
    edge(t, READER, 0x1ddca6b, 0x262c5c0)
    edge(t, READER, 0x1ddcb92, 0x1e9c640)
    for pos, letter in [(0x1e9d346, b'v'), (0x1e9d3ac, b'm'), (0x1e9d412, b'b')]:
        assert t.read(lea(t, pos), 1) == letter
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
        assert frames[a]['end'] == t.fde[a] == a + n
        if selected is None:
            [selected] = [(o, f) for o in objects for f in o.funcs
                          if len(f[1]) == n and contains in f[0] and 'Entry' in f[0]]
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
        if a == 0x262c5c0:
            eh = key_frame(t, obj, fn, frame)
        else:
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
        assert off
        for pos in off:
            [sym] = [sym for i, k, sym, add in fn[2] if i == pos and k == 4 and add == -4]
            actual = resolve(owner, sym)
            if dest in selected:
                assert actual == selected[dest]
            else:
                selected[dest] = actual
                helpers[dest] = compare(dest, n, tag, actual)[2]
        return actual

    rows, bodies = [], bytearray()
    obj, fn, name, target, rel, result, eh, counts, literals = compare(a, 755, 'visit_seq')
    assert PAIR in name and JSON in name and b'duplicate key' in literals
    want = [READER, GROW, FREE, TREE, FREE, BUILD, 0x5f7454, 0x2e322d0, ROW,
            FREE, RESUME, PANIC, ALT, PANIC, VECTOR, RESUME, PANIC]
    bound = bindings(t, obj, fn, a, target, want)
    for dst in [READER, GROW, BUILD, ROW, ALT, VECTOR]:
        assert PAIR in bound[want.index(dst)]['symbol']
    assert t.read(0x27f7a29, 4) == bytes.fromhex('4983c648')
    assert t.read(0x27f7a39, 7) == bytes.fromhex('48f7d970e273e9')
    assert t.read(0x27f7a44, 8) == bytes.fromhex('48c1e004488d3440')
    assert t.read(0x27f7a61, 8) == bytes.fromhex('48c1e003488d34c0')
    # Resolve the actual grow symbol through the target GOT slot.
    grow = resolve(obj, fn[2][1][2])
    compare(SLOTS[GROW], 100, 'grow_one', grow)
    vec, drop = follow(obj, fn, target, a, VECTOR, 223, 'drop_in_place')
    vector = t.read(VECTOR, 223)
    bindings(t, vec, drop, VECTOR, vector, [FREE, TREE, FREE, ROW, FREE, RESUME, PANIC])
    follow(vec, drop, vector, VECTOR, ROW, 44, 'drop_in_place')
    for dst in (ROW, ALT):
        owner, cleanup = follow(obj, fn, target, a, dst, 44, 'drop_in_place')
        bindings(t, owner, cleanup, dst, t.read(dst, 44), [TREE, FREE])
        wrong = ALT if dst == ROW else ROW
        assert not c.byte_progress.compare(cleanup[1], t.read(wrong, 44),
                                           c.rows_for(cleanup))['relocation_qualified']
    print('two row drops with equal destinations reject swapping')
    own, elem = follow(obj, fn, target, a, READER, 1008, 'next_element_seed')
    reader = t.read(READER, 1008)
    for dest, length, tag in [(0x262c5c0, 669, 'ReferenceOracleKey'),
                              (0x1dbe700, 303, 'has_next_element'),
                              (0x1d77cf0, 256, 'end_seq'),
                              (0x1daa8e0, 135, 'drop_in_place')]:
        follow(own, elem, reader, READER, dest, length, tag)
    vt = 0x6421298
    tables = [sym['st_shndx'] for pos, k, sym, add in elem[2]
              if READER + pos - add + struct.unpack_from('<i', reader, pos)[0] == vt]
    assert len(tables) == 3 and len(set(tables)) == 1
    table = tables[0]
    assert own.bytes(table) == t.read(vt, 32) == struct.pack('<4Q', 0, 0, 1, 0)
    [(pos, (kind, method, add))] = own.relocs[table].items()
    assert (pos, kind, add, t.rel[vt+24]) == (24, 1, 0, 0x26a13d0)
    fmt_owner, formatter = resolve(own, method)
    assert b'a tuple of size 2' in compare(0x26a13d0, 25, 'TupleVisitor',
                                          (fmt_owner, formatter))[-1]
    print('tuple table', hex(vt), 'slot +24', hex(t.rel[vt+24]))

    def miss(owner, f, index, dst, tag):
        pos, kind, sym, add = f[2][index]
        start = a if f is fn else READER
        assert kind == 4 and start + pos - add + struct.unpack('<i', t.read(start+pos, 4))[0] == dst
        _, other = resolve(owner, sym)
        assert tag in other[0]
        body = other[1]
        expected = t.read(dst, t.fde[dst]-dst)
        print('unmatched', hex(dst), tag, 'source', len(body), sha(body),
              'target', len(expected), sha(expected))
        if len(body) == len(expected):
            score = c.byte_progress.compare(body, expected, c.rows_for(other))
            bad = score['non_relocation_bytes'] - score['equal_non_relocation_bytes']
            print('non-field differences', bad)
            assert bad == 14 and dst == TREE
        return other

    tree = miss(obj, fn, 3, TREE, 'BTreeMap')
    assert miss(own, elem, 7, TREE, 'BTreeMap') == tree
    miss(obj, fn, 5, BUILD, 'build')
    miss(obj, fn, 7, 0x2e322d0, 'custom')
    miss(own, elem, 1, 0x1d75420, 'peek_error')
    miss(own, elem, 6, 0x1e9c640, 'MedianStreamTracker')
    for shifted in (a-1, a+1):
        assert not c.byte_progress.compare(fn[1], t.read(shifted, 755), rel)['relocation_qualified']
    for off in (0, 0x27f7a2c-a, 0x27f7a3c-a, len(target)-5):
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
    print('rejected 4 byte changes and', len(rel), 'redirections')
    rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                     component='foundation', dependency=None, rust_symbol=name,
                     symbol='ReferenceOracle ktm SmallMap::visit_seq ' + JSON,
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
