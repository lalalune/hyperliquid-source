"""RE-001 #3906. Hyperliquidity spot range JSON sequence reader in #115."""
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
FREE, CUSTOM = 0x64df4a0, 0x2e322d0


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
                          if len(f[1]) == n and contains in f[0] and 'Entry' in f[0]]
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


    a, n, caller, site = 0x2803960, 531, 0x2d88950, 0x2d88a41
    seed, vt = 0x1de8960, 0x64216d8
    obj, fn, name, target, rel, result, eh, counts, literals = compare(a, n, 'visit_seq')
    if not (PAIR in name and JSON in name and b'duplicate key' in literals):
        raise AssertionError()
    if not (t.read(0x2803a60, 4) == bytes.fromhex('4983c628')):
        raise AssertionError()
    if not (t.read(0x2803a6d, 5) == bytes.fromhex('4885c07eee')):
        raise AssertionError()
    if not (t.read(0x2803a75, 8) == bytes.fromhex('48c1e003488d3440')):
        raise AssertionError()
    want = [seed, GROW, FREE, FREE, BUILD, 0x5f7454, CUSTOM, FREE,
            VECTOR, RESUME, VECTOR, RESUME]
    bound = bindings(t, obj, fn, a, target, want)
    for dst in [GROW, seed, BUILD, VECTOR]:
        if not (PAIR in bound[want.index(dst)]['symbol']):
            raise AssertionError()
    grow = resolve(obj, fn[2][1][2])
    compare(SLOTS[GROW], 100, 'grow_one', grow)
    vec, drop = follow(obj, fn, target, a, VECTOR, 132, 'drop_in_place')
    bindings(t, vec, drop, VECTOR, t.read(VECTOR, 132), [FREE, FREE])
    follow(obj, fn, target, a, CUSTOM, 123, 'custom')
    miss(obj, fn, a, BUILD, 'build')
    own, elem = follow(obj, fn, target, a, seed, 849, 'next_element_seed')
    reader = t.read(seed, 849)
    miss(own, elem, seed, 0x1d75420, 'peek_error')
    miss(own, elem, seed, 0x22a83b0, 'Entry')
    for dest, length, tag in [(0x1dbe700, 303, 'has_next_element'),
                              (0x1d77cf0, 256, 'end_seq'),
                              (0x1d77620, 389, 'deserialize'),
                              (0x1da1c60, 119, 'drop_in_place'),
                              (0x2cf1300, 82, 'invalid_length')]:
        follow(own, elem, reader, seed, dest, length, tag)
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

    # This root resolves the same target separately. The tuple's actual
    # Entry relocation above names a different body in this build.
    [(opt, value)] = [(o, f) for o in objects for f in o.funcs
                      if len(f[1]) == 394 and 'Range' in f[0] and 'Option' in f[0]]
    dec = compare(0x22a83b0, 394, 'deserialize', (opt, value))
    if not ('Option<map_rows::Range>' in dec[2]):
        raise AssertionError()
    miss(opt, value, 0x22a83b0, 0x1d77b20, 'error')
    [tab] = [sym['st_shndx'] for off, k, sym, add in value[2]
             if k == 2 and 0x22a83b0 + off - add + struct.unpack_from('<i', dec[3], off)[0] == 0x6451008]
    if not (opt.bytes(tab) == t.read(0x6451008, 32)):
        raise AssertionError()
    if not (set(opt.relocs[tab]) == {0, 16}):
        raise AssertionError()
    for slot, text in [(0, b'order_sz'), (16, b'points')]:
        k, sym, add = opt.relocs[tab][slot]
        if not (k == 1 and add == 0):
            raise AssertionError()
        start, length = sym['st_value'], sym['st_size']
        if not (length == len(text)):
            raise AssertionError()
        if not (opt.bytes(sym['st_shndx'])[start:start+length] == text == t.read(t.rel[0x6451008+slot], len(text))):
            raise AssertionError()
        print('field', hex(0x6451008+slot), text)
    rec, record = follow(opt, value, dec[3], 0x22a83b0, 0x1f88db0, 2381, 'Range')
    for dst, size, tag in [(0x1e29610, 515, 'deserialize_seq'), (0x1d92de0, 97, 'drop_in_place')]:
        follow(rec, record, t.read(0x1f88db0, 2381), 0x1f88db0, dst, size, tag)
    for shifted in (a-1, a+1):
        if not (not c.byte_progress.compare(fn[1], t.read(shifted, n), rel)['relocation_qualified']):
            raise AssertionError()
    probes = [0, 0x2803a63-a, 0x2803a70-a, 0x2803a78-a, n-5]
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
                     symbol='Hyperliquidity spot_to_range SmallMap::visit_seq ' + JSON,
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
