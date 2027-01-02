"""RE-001 #3906. FirewallIps extension sequence visitors in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import RESUME, SLOTS, imports, unwind





START = 0x27e5f40
GROW, FREE = 0x64e6718, 0x64df4a0
SLOTS[GROW] = 0x5962770


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    for src, pos, dst in [
        (0x2c7e9d0, 0x2c7ea96, 0x26a3cb0), (0x2c7f100, 0x2c7f1e2, 0x26a3cb0),
        (0x26a3cb0, 0x26a3f87, 0x17bf280), (0x17bf280, 0x17bf47f, START),
        (0x17bf280, 0x17bf2b4, 0x1b94970), (0x1b94970, 0x1b94aa5, 0x279bc80),
        (0x1b94970, 0x1b94b53, 0x27fcfe0), (0x1b94970, 0x1b94e68, 0x27ce3c0),
        (START, 0x27e5fa4, 0x2dab4d0), (START, 0x27e602b, 0x26473f0),
        (START, 0x27e604a, 0x263c100), (START, 0x27e6107, 0x263c100),
        (0x279bc80, 0x279be98, 0x2dab4d0), (0x27fcfe0, 0x27fd150, 0x2dab4d0),
        (0x27ce3c0, 0x27ce559, 0x2dab4d0), (0x27aed00, 0x27aee8b, 0x2dab4d0),
        (0x27f6420, 0x27f657c, 0x2dab4d0),
    ]:
        edge(t, src, pos, dst)
        print('edge', hex(src), hex(pos), hex(dst))
    if not (lea(t, 0x26a3f71) == 0x602044 and t.read(0x602044, 11) == b'FirewallIps'):
        raise AssertionError()
    if not (t.read(0x17bf470, 5) == bytes.fromhex('c644241400')):
        raise AssertionError()
    if not (t.read(0x27e5f73, 4) == bytes.fromhex('4080fd02')):
        raise AssertionError()
    if not (t.read(0x27e60ad, 4) == bytes.fromhex('488d0c92')):
        raise AssertionError()
    if not (t.read(0x2779e70, 4) == bytes.fromhex('4983c428')):
        raise AssertionError()
    if not (lea(t, 0x27e6184) == 0x641ccb0):
        raise AssertionError()
    msg = b'failed to fill whole buffer'
    if not (t.read(0x641ccb8, 8) == struct.pack('<Q', len(msg))):
        raise AssertionError()
    if not (t.read(t.rel[0x641ccb0], len(msg)) == msg):
        raise AssertionError()
    for pc in [0x2647414, 0x263c125]:
        if not (lea(t, pc) == 0x6436190 and t.rel[0x64361a8] == 0x26a13d0):
            raise AssertionError()
    if not (lea(t, 0x26a13db) == 0x5f3f54):
        raise AssertionError()
    if not (t.read(0x5f3f54, 17) == b'a tuple of size 2'):
        raise AssertionError()
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]



    def data_section(owner, sym):
        if sym['st_shndx'] == 'SHN_UNDEF':
            [(owner, sym)] = [(o, item) for o in objects for item in (o.st.get_symbol_by_name(sym.name) or [])
                              if isinstance(item['st_shndx'], int)]
        if not (sym['st_value'] == 0):
            raise AssertionError()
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



    # Same model, separate profile. Only the eight-unit visitor is registered.
    SLOTS[0x64e8550] = 0x4f38ba0
    [(builder_obj, builder_fn)] = [(o, f) for o in (c.Obj(p) for p in c.objects(args.builder, 'map_rows'))
                                   for f in o.funcs if '5build' in f[0] and 'FirewallEntry' in f[0]
                                   and len(f[1]) == 448]
    b = 0x2dab4d0
    _, _, model, linked, _, metrics, builder_eh, _, _ = compare(b, 448, '5build', (builder_obj, builder_fn))
    if not (model.endswith('build::<core::net::ip_addr::Ipv4Addr, map_rows::FirewallEntry>')):
        raise AssertionError()
    refs = [FREE, 0x23af180, FREE, 0x24cfb70, 0x26cc8e0, 0x64e8550,
            0x2de3160, RESUME, 0x2de8120, RESUME]
    builder_fields = bindings(t, builder_obj, builder_fn, b, linked, refs)
    if not (t.read(0x2dab56f, 4) == bytes.fromhex('4983fc40')):
        raise AssertionError()
    if not (t.read(0x2dab51b, 3) == bytes.fromhex('3b5128')):
        raise AssertionError()
    print('three-unit helper', hex(b), sha(builder_fn[1]), metrics['raw_equal_bytes'],
          metrics['equal_non_relocation_bytes'], [hex(v) for v in refs])
    builder = dict(profile_units=3, start=b, bytes=448, symbol=model,
                   source_sha256=sha(builder_fn[1]), target_sha256=sha(linked),
                   fields=builder_fields, unwind=builder_eh, comparison=metrics)
    a, n = START, 835
    obj, fn, name, target, rel, result, eh, counts, literals = compare(a, n, 'visit_seq')
    if not ('Ipv4Addr, map_rows::FirewallEntry' in name and 'rmp_serde::decode::ExtDeserializer' in name):
        raise AssertionError()
    if not (b'duplicate key' in literals):
        raise AssertionError()
    want = [0x2dab4d0, 0x26473f0, 0x263c100, GROW, 0x263c100, GROW, 0x641ccb0,
            FREE, FREE, 0x5f7454, 0x18bdb30, FREE, 0x2779e40, RESUME, 0x2779e40, RESUME]
    bound = bindings(t, obj, fn, a, target, want)
    helpers = {}
    for dst, (_, _, sym, _) in zip(want, fn[2], strict=True):
        if dst == 0x641ccb0:
            owner, sec = data_section(obj, sym)
            if not (owner.bytes(sec) == t.read(dst, 24) == struct.pack("<3Q", 0, len(msg), 37)):
                raise AssertionError()
            [(pos, (kind, text, add))] = owner.relocs[sec].items()
            if not ((pos, kind, add) == (0, 1, 0)):
                raise AssertionError()
            if not (owner.bytes(text['st_shndx'])[text['st_value']:][:len(msg)] == msg):
                raise AssertionError()
            print('short read', hex(dst), msg)
        if dst in helpers or dst not in (0x2dab4d0, 0x26473f0, 0x263c100, GROW, 0x2779e40):
            continue
        owner, f = resolve(obj, sym)
        dest = SLOTS.get(dst, dst)
        body = t.read(dest, t.fde[dest]-dest)
        info = dict(compiled=len(f[1]), target=len(body), compiled_sha256=sha(f[1]), target_sha256=sha(body))
        if len(f[1]) == len(body):
            diff = c.byte_progress.compare(f[1], body, c.rows_for(f))
            info.update(qualified=diff['relocation_qualified'], raw=diff['raw_equal_bytes'])
        if dst in (0x26473f0, 0x263c100):
            if not (info['qualified']):
                raise AssertionError()
            [table] = [s for x, k, s, add in f[2] if k == 2 and
                       dest+x-add+struct.unpack_from('<i', body, x)[0] == 0x6436190]
            own, sec = data_section(owner, table)
            if not (own.bytes(sec) == t.read(0x6436190, 32) == struct.pack('<4Q', 0, 0, 1, 0)):
                raise AssertionError()
            [(pos, (kind, method, add))] = own.relocs[sec].items()
            if not ((pos, kind, add) == (24, 1, 0)):
                raise AssertionError()
            method_fn = resolve(own, method)
            if not (b'a tuple of size 2' in compare(0x26a13d0, 25, 'TupleVisitor', method_fn)[-1]):
                raise AssertionError()
        helpers[dst] = info
        print('helper', hex(dest), len(f[1]), len(body), info.get('qualified'), info.get('raw'))
    for shifted in (a-1, a+1):
        if not (not c.byte_progress.compare(fn[1], t.read(shifted, n), rel)['relocation_qualified']):
            raise AssertionError()
    for off in (0, 0x36, 0x16d, n-5):
        bad = bytearray(target)
        bad[off] ^= 1
        if not (not c.byte_progress.compare(fn[1], bad, rel)['relocation_qualified']):
            raise AssertionError()
    for field, wrong in [(1, 0x263c100), (2, 0x26473f0)] + [(j, dest+1) for j, dest in enumerate(want)]:
        bad = bytearray(target)
        pos = rel[field]['offset']
        struct.pack_into('<i', bad, pos, wrong-a-pos-4)
        if not (c.byte_progress.compare(fn[1], bad, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            bindings(t, obj, fn, a, bad, want)
        except AssertionError:
            continue
        raise AssertionError('accepted redirected field')
    print('rejected shifts, four code flips, 16 displacements and both reader swaps')
    bodies = fn[1]
    rows = [dict(start=a, end=t.fde[a], caller='0x17bf280', call_site='0x17bf47f',
                 component='foundation', dependency=None, rust_symbol=name,
                 symbol='FirewallIps SmallMap::visit_seq rmp_serde ExtDeserializer',
                 body_sha256=sha(bodies), target_body_sha256=sha(target), offset=0,
                 raw_equal_bytes=result['raw_equal_bytes'], comparison=result,
                 builder_control=builder, helpers=helpers, operands=dict(counts), relocations=bound, unwind=eh)]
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
    parser.add_argument('builder', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
