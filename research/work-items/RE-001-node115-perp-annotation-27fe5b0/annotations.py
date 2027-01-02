"""RE-001 #3906. PerpDex annotation sequence readers in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import BYTE, JSON, RESUME, SLOTS, imports, unwind

PAIR = 'alt_state_decode::exch::Perp, alt_state_decode::exch::Annotation'
GROW, BUILD = 0x64e67d8, 0x2dae0d0
VALUE, ROW, VECTOR = 0x230ac20, 0x2783680, 0x2775140
SLOTS.update({GROW: 0x43bcbb0, 0x64e8608: 0x3703c70})
# Size, caller, call, access, tuple reader, insertion stride instruction.
CASES = {
    0x27fe5b0: (1016, 0x1c28a60, 0x1c28f58, BYTE, 0x2651a00, 0x27fe678),
    0x28051c0: (752, 0x2d5c5d0, 0x2d5c6c1, JSON, 0x1dcea10, 0x2805235),
}


def targets(fmt, reader):
    free, msg = 0x64df4a0, 0x5f7454
    if fmt == JSON:
        head = [reader, GROW, VALUE, free, BUILD, msg, 0x2e322d0]
    else:
        head = [0x64df480, 0x64df498, reader, GROW, BUILD, VALUE, free,
                msg, 0x18bdb30, 0x642e2b8, 0x64df520]
    return head + [ROW, VECTOR, RESUME, VECTOR, RESUME]


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    for parent, calls, site, child in [
        (0x19fd1b0, (0x19fd611, 0x19ff019), 0x19ff453, 0x1c28a60),
        (0x1ee7330, (0x1ee77f3, 0x1ee8811), 0x1ee8dc6, 0x2d5c5d0),
    ]:
        for call in calls:
            edge(t, parent, call, child)
        text = b'perp_to_annotationstruct PerpDex with 4 elements'
        if not (parent < site < t.fde[parent]):
            raise AssertionError()
        if not (t.read(lea(t, site), len(text)) == text):
            raise AssertionError()
        print(hex(parent), *map(hex, calls), hex(child), hex(site), text)
    edge(t, 0x1dcea10, 0x1dceb87, 0x1f58e60)
    edge(t, VECTOR, 0x2775163, VALUE)
    if not (t.read(0x27fe5da, 4) == struct.pack('<I', (1 << 20)//120)):
        raise AssertionError()
    if not (t.read(0x2775179, 4) == bytes.fromhex('486bf078')):
        raise AssertionError()
    for vt in (0x64347d0, 0x64218f8):
        if not (t.read(vt, 32) == struct.pack('<4Q', 0, 0, 1, 0)):
            raise AssertionError()
        if not (t.rel[vt+24] == 0x26a13d0):
            raise AssertionError()
    if not (t.read(lea(t, 0x26a13db), 17) == b'a tuple of size 2'):
        raise AssertionError()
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
                          if len(f[1]) == n and contains in f[0] and 'Annotation' in f[0]]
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

    if args.control:
        # Separate build. The two 252-byte sorts have different callees.
        edge(t, 0x23ac460, 0x23ac476, 0x22c5af0)
        edge(t, 0x23ac460, 0x23ac535, 0x1d03e90)
        edge(t, 0x22c5af0, 0x22c5ba2, 0x2829380)
        edge(t, 0x2829380, 0x28293b3, ROW)
        edge(t, 0x3703c70, 0x3703d23, 0x3e8a600)
        edge(t, 0x36e39c0, 0x36e3a73, 0x3e59970)
        edge(t, 0x4245030, 0x424577c, 0x3e8a600)
        if not (t.rel[0x64e8608] == 0x3703c70):
            raise AssertionError()
        if not (t.rel[0x64e5590] == 0x36e39c0):
            raise AssertionError()
        SLOTS[0x64ea2d0] = 0x4245030
        for a, n, tag in [(0x22c5af0, 367, 'SpecFromIter'), (0x1d03e90, 3368, 'NodeRef'),
                          (0x2829380, 100, 'IntoIter'), (0x3703c70, 252, 'driftsort_main'),
                          (0x3e8a600, 1916, 'drift'), (0x4245030, 1956, 'quicksort')]:
            obj, fn, name, target, rel, *_ = compare(a, n, tag)
            if not ('exch::Perp' in name and 'exch::Annotation' in name):
                raise AssertionError()
            changed = bytearray(target)
            changed[0] ^= 1
            if not (not c.byte_progress.compare(fn[1], changed, rel)['relocation_qualified']):
                raise AssertionError()
            if a == 0x3703c70:
                bindings(t, obj, fn, a, target, [
                    0x64df498, 0x64df480, 0x3e8a600, 0x64df4a0,
                    0x64df498, 0x36cdb40, RESUME, 0x64df4c0])
                other = t.read(0x36e39c0, n)
                if not (c.byte_progress.compare(fn[1], other, rel)['relocation_qualified']):
                    raise AssertionError()
                print('masked twin 0x36e39c0 calls 0x3e59970, excluded')
            if a == 0x3e8a600:
                q, copy = 0x64ea2d0, 0x64df508
                bindings(t, obj, fn, a, target, [q, copy, q, q, copy, q])
        for a, n, access in [(0x27fe5b0, 1012, BYTE), (0x28051c0, 752, JSON)]:
            [fn] = [f for o in objects for f in o.funcs if len(f[1]) == n
                    and 'MapVisitor' in f[0] and 'Annotation' in f[0]]
            if not (access in c.demangle([fn[0]])[0]):
                raise AssertionError()
            print('control visitor', hex(a), 'source', n, sha(fn[1]), 'target', t.fde[a]-a)
            if access == JSON:
                score = c.byte_progress.compare(fn[1], t.read(a, n), c.rows_for(fn))
                if not (not score['relocation_qualified']):
                    raise AssertionError()
                if not (score['equal_non_relocation_bytes'] == 700):
                    raise AssertionError()
                print('control JSON', score)
        return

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

    for a, n, tag in [(0x2651a00, 132, 'visit_u8'), (0x1dcea10, 1069, 'next_element_seed')]:
        o, f, name, data, fields, *_ = compare(a, n, tag)
        helpers[a] = name
        selected[a] = (o, f)
        if a == 0x1dcea10:
            follow(o, f, data, a, 0x1dae0d0, 189, 'drop_in_place')
            follow(o, f, data, a, 0x1d9c810, 89, 'drop_in_place')
        slot = 0x64347d0 if a == 0x2651a00 else 0x64218f8
        tables = {sym['st_shndx'] for off, _, sym, add in f[2]
                  if a + off - add + struct.unpack_from('<i', data, off)[0] == slot}
        [table] = tables
        if not (o.bytes(table) == t.read(slot, 32)):
            raise AssertionError()
        [(pos, (kind, method, add))] = o.relocs[table].items()
        if not ((pos, kind, add) == (24, 1, 0)):
            raise AssertionError()
        form_obj, form = resolve(o, method)
        if not (len(form[1]) == 25 and 'TupleVisitor' in form[0]):
            raise AssertionError()
        if not (c.byte_progress.compare(form[1], t.read(0x26a13d0, 25),
                                       c.rows_for(form))['relocation_qualified']):
            raise AssertionError()
        if not (b'a tuple of size 2' in c.operand_check(t, form_obj, form, 0x26a13d0)[2]):
            raise AssertionError()
        print('tuple expectation', hex(slot), hex(t.rel[slot+24]), 'a tuple of size 2')
    rows, bodies = [], bytearray()
    for a, (size, caller, site, fmt, reader, scale) in CASES.items():
        edge(t, caller, site, a)
        advance = 0x27fe904 if fmt == BYTE else 0x28053b1
        if not (t.read(advance, 4) == bytes.fromhex('4983c608')):
            raise AssertionError()
        if not (t.read(scale, 4) == bytes.fromhex('496bcd78')):
            raise AssertionError()
        obj, fn, name, target, rel, result, eh, counts, literals = compare(a, size, 'visit_seq')
        if not (fmt in name and PAIR in name and b'duplicate key' in literals):
            raise AssertionError()
        want = targets(fmt, reader)
        bound = bindings(t, obj, fn, a, target, want)
        if not (bound[want.index(reader)]['symbol'] == helpers[reader]):
            raise AssertionError()
        for dst in (GROW, BUILD, ROW, VECTOR):
            if not (PAIR in bound[want.index(dst)]['symbol']):
                raise AssertionError()
        if not (bound[want.index(VALUE)]['symbol'].endswith('::<alt_state_decode::exch::Annotation>')):
            raise AssertionError()
        follow(obj, fn, target, a, reader, t.fde[reader]-reader, 'Annotation')
        follow(obj, fn, target, a, VALUE, 189, 'drop_in_place')
        follow(obj, fn, target, a, ROW, 189, 'drop_in_place')
        vec, drop = follow(obj, fn, target, a, VECTOR, 95, 'drop_in_place')
        vcode = t.read(VECTOR, 95)
        bindings(t, vec, drop, VECTOR, vcode, [VALUE, 0x64df4a0])
        follow(vec, drop, vcode, VECTOR, VALUE, 189, 'drop_in_place')
        for dst in (ROW, VALUE, 0x1dae0d0):
            owner, cleanup = selected[dst]
            bindings(t, owner, cleanup, dst, t.read(dst, 189), [0x64df4a0]*5)
        builder, build = follow(obj, fn, target, a, BUILD, 428, 'build')
        if a == min(CASES):
            b = t.read(BUILD, 428)
            bindings(t, builder, build, BUILD, b, [
                VALUE, 0x64df4a0, 0x23ac460, 0x24d11e0, 0x26d2c80, 0x64e8608,
                0x2dd7cb0, RESUME, 0x2ddd150, RESUME, 0x64df4c0])
            follow(builder, build, b, BUILD, VALUE, 189, 'drop_in_place')
            deque, shrink = follow(builder, build, b, BUILD, 0x24d11e0, 327, 'shrink_to')
            follow(deque, shrink, t.read(0x24d11e0, 327), 0x24d11e0, 0x2489250, 128, 'Guard')
            cleanup, drop_deque = follow(builder, build, b, BUILD, 0x2ddd150, 86, 'drop_in_place')
            follow(cleanup, drop_deque, t.read(0x2ddd150, 86), 0x2ddd150, 0x24f9a60, 160, 'VecDeque')
            alias_obj, alias_fn = follow(builder, build, b, BUILD, 0x2dd7cb0, 95, 'drop_in_place')
            if not (alias_fn[1] == drop[1]):
                raise AssertionError()
            alias_code = t.read(0x2dd7cb0, 95)
            bindings(t, alias_obj, alias_fn, 0x2dd7cb0, alias_code, [VALUE, 0x64df4a0])
            follow(alias_obj, alias_fn, alias_code, 0x2dd7cb0, VALUE, 189, 'drop_in_place')
            print('builder and visitor vector drops share one shape and both destinations')
            for offset, addr, tag in [(0xd0, 0x23ac460, 'from_iter'), (0x175, 0x3703c70, 'driftsort_main')]:
                [symbol] = [sym for pos, _, sym, _ in build[2] if pos == offset]
                _, candidate = resolve(builder, symbol)
                if not (tag in candidate[0] and len(candidate[1]) != t.fde[addr]-addr):
                    raise AssertionError()
                print('unmatched', hex(addr), tag, 'source', len(candidate[1]), sha(candidate[1]),
                      'target', t.fde[addr]-addr, sha(t.read(addr, t.fde[addr]-addr)))
            follow(builder, build, b, BUILD, 0x26d2c80, 354, 'insertion_sort')
            if not (t.read(0x2dae174, 4) == bytes.fromhex('4983fc40')):
                raise AssertionError()
            changed = bytearray(b)
            changed[0x2dae177-BUILD] ^= 1
            if not (not c.byte_progress.compare(build[1], changed, c.rows_for(build))['relocation_qualified']):
                raise AssertionError()
            print('builder threshold 64, 65 rejected')
        for off in (0, scale+3-a, advance+3-a, len(target)-5):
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
                         symbol='SmallMap<Perp, Annotation>::visit_seq ' + fmt,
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
    parser.add_argument('--control', action='store_true')
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
