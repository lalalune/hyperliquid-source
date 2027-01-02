"""RE-001 #3906. Delegations user_to_delegations JSON sequence visitor in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import JSON, RESUME, SLOTS, imports, unwind

PAIR = 'alt_state_decode::User, map_rows::Entry'
GROW, FREE, PANIC = 0x64e6748, 0x64df4a0, 0x64df4c0
SLOTS[GROW] = 0x43bbe90
READER, TREE, BUILD = 0x1de6fc0, 0x2470ac0, 0x2da69a0
ROW, ALT, VECTOR = 0x2303500, 0x277a530, 0x277b170


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    caller, site, a = 0x2d99a30, 0x2d99b21, 0x2813ce0
    for pos in (0x1efb5fb, 0x1efb772):
        edge(t, 0x1efb210, pos, caller)
    edge(t, caller, site, a)
    edge(t, a, 0x2813d8c, READER)
    edge(t, READER, 0x1de710e, 0x1e3e180)
    edge(t, READER, 0x1de7252, 0x2d6ea20)
    for parent, call, child in [
        (0x2d6ea20, 0x2d6eb11, 0x27db110), (0x27db110, 0x27db1b1, 0x1dd27b0),
        (0x1dd27b0, 0x1dd2a1c, 0x1f65760), (0x2d6ea20, 0x2d6ec55, 0x27bb720),
        (0x27bb720, 0x27bb82a, 0x1dbcfb0), (0x1dbcfb0, 0x1dbd040, 0x1f65760),
        (0x1efb210, 0x1efb65e, 0x2d85f70), (0x2d85f70, 0x2d86061, 0x27edd50)
    ]:
        edge(t, parent, call, child)
        print('edge', hex(parent), hex(call), hex(child))
    assert t.rel[lea(t, 0x1f65d7b)] == 0x5d393f
    assert t.read(0x5d393f, 33) == b'struct Delegation with 2 elements'
    assert t.rel[lea(t, 0x1f65e3c) + 24] == 0x2c7d2f0
    for pos, label in [(0x1efb92e, b'user_to_delegationsstruct Delegations with 2 elements'),
                       (0x1efbc1e, b'validator_to_state'), (0x2c7d2fb, b'struct Delegation')]:
        assert t.read(lea(t, pos), len(label)) == label
        print(hex(pos), hex(lea(t, pos)), label)
    assert t.read(0x1f65a2f, 8) + t.read(0x1f65a3f, 4) == b'locked_until'
    assert t.read(0x1f65a55, 2) + t.read(0x1f65a5f, 1) == b'wei'
    assert t.read(0x1f65af3, 7) == bytes.fromhex('3c770f94c13c74')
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
    obj, fn, name, target, rel, result, eh, counts, literals = compare(a, 687, 'visit_seq')
    assert PAIR in name and JSON in name and b'duplicate key' in literals
    want = [READER, GROW, FREE, TREE, FREE, BUILD, 0x5f7454, 0x2e322d0, ROW,
            FREE, RESUME, PANIC, ALT, PANIC, VECTOR, RESUME, PANIC]
    bound = bindings(t, obj, fn, a, target, want)
    for dst in [READER, GROW, BUILD, ROW, ALT, VECTOR]:
        assert PAIR in bound[want.index(dst)]['symbol']
    assert t.read(0x2813e48, 4) == bytes.fromhex('4983c638')
    assert t.read(0x2813e58, 7) == bytes.fromhex('48f7d970e373e9')
    assert t.read(0x2813e62, 8) == bytes.fromhex('48c1e004488d3440')
    assert t.read(0x2813e7e, 4) == bytes.fromhex('486bf038')
    # Resolve the actual grow symbol through the target GOT slot.
    grow = resolve(obj, fn[2][1][2])
    compare(SLOTS[GROW], 100, 'grow_one', grow)
    vec, drop = follow(obj, fn, target, a, VECTOR, 219, 'drop_in_place')
    vector = t.read(VECTOR, 219)
    bindings(t, vec, drop, VECTOR, vector, [FREE, TREE, FREE, ROW, FREE, RESUME, PANIC])
    follow(vec, drop, vector, VECTOR, ROW, 44, 'drop_in_place')
    for dst in (ROW, ALT):
        owner, cleanup = follow(obj, fn, target, a, dst, 44, 'drop_in_place')
        bindings(t, owner, cleanup, dst, t.read(dst, 44), [TREE, FREE])
        wrong = ALT if dst == ROW else ROW
        assert not c.byte_progress.compare(cleanup[1], t.read(wrong, 44),
                                           c.rows_for(cleanup))['relocation_qualified']
    print('two row drops with equal destinations reject swapping')
    own, elem = follow(obj, fn, target, a, READER, 1109, 'next_element_seed')
    reader = t.read(READER, 1109)
    for dest, length, tag in [(0x1e3e180, 291, 'deserialize_str'),
                              (0x1dbe700, 303, 'has_next_element'),
                              (0x1d77cf0, 256, 'end_seq'),
                              (0x1da6f10, 135, 'drop_in_place')]:
        follow(own, elem, reader, READER, dest, length, tag)
    vt = 0x6421a78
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

    # The intermediate map reader differs. Check the two children by
    # independent symbols, then follow their actual shared relocation.
    for start, length, tag in [(0x1dd27b0, 960, 'next_element_seed'),
                               (0x1dbcfb0, 182, 'next_value_seed')]:
        [candidate] = [(o, f) for o in objects for f in o.funcs
                       if len(f[1]) == length and tag in f[0] and 'Delegation' in f[0]]
        parent, seed, _, body = compare(start, length, tag, candidate)[:4]
        dec, record = follow(parent, seed, body, start, 0x1f65760, 2039, 'Delegation')
    for addr, repeats in [(0x6421f58, 2), (0x64269b0, 1)]:
        entries = [sym['st_shndx'] for off, k, sym, add in record[2]
                   if k == 2 and 0x1f65760 + off - add +
                   struct.unpack('<i', t.read(0x1f65760+off, 4))[0] == addr]
        assert len(entries) == repeats and len(set(entries)) == 1
        section = entries[0]
        assert dec.bytes(section) == t.read(addr, len(dec.bytes(section)))
        [(slot, (kind, member, add))] = dec.relocs[section].items()
        assert kind == 1 and add == 0
        if addr == 0x6421f58:
            assert slot == 0 and dec.bytes(section) == struct.pack('<QQ', 0, 33)
            assert dec.bytes(member['st_shndx']) == t.read(t.rel[addr], 33)
        else:
            assert slot == 24 and dec.bytes(section) == struct.pack('<4Q', 0, 0, 1, 0)
            method = resolve(dec, member)
            assert 'Delegation' in method[1][0]
            assert b'struct Delegation' in compare(t.rel[addr+slot], 25, 'Visitor', method)[-1]
        print('record data', hex(addr), slot, hex(t.rel[addr+slot]))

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
            assert (dst, bad) in [(TREE, 14), (BUILD, 141)]
        return other

    tree = miss(obj, fn, 3, TREE, 'BTreeMap')
    assert miss(own, elem, 7, TREE, 'BTreeMap') == tree
    miss(own, elem, 6, 0x2d6ea20, 'deserialize')
    miss(obj, fn, 5, BUILD, 'build')
    miss(obj, fn, 7, 0x2e322d0, 'custom')
    miss(own, elem, 1, 0x1d75420, 'peek_error')
    for shifted in (a-1, a+1):
        assert not c.byte_progress.compare(fn[1], t.read(shifted, 687), rel)['relocation_qualified']
    for off in (0, 0x2813e4b-a, 0x2813e5b-a, len(target)-5):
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
                     symbol='Delegations user_to_delegations SmallMap::visit_seq ' + JSON,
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
