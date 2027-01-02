"""RE-001 #3906. SetReferenceOracleConfig direct JSON object arm in #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import RESUME, SLOTS, imports, unwind


PAIR = 'alloc::string::String, alt_state_decode::votes::UnvalidatedReferenceOracleConfigChange'
GROW, FREE, BUILD = 0x64e65a8, 0x64df4a0, 0x2da2310
SLOTS[GROW] = 0x43bc2f0
ROW, VECTOR, CUSTOM = 0x277ade0, 0x277b800, 0x2e322d0

MAP = 'serde_json::de::MapAccess<serde_json::read::StrRead>'
KEY, VALUE = 0x1db99f0, 0x1dbe040


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    a, n, caller, site = 0x27c7dd0, 737, 0x2d8eb70, 0x2d8eda5
    for src, pos, dst in [
        (0x1e11970, 0x1e11dec, caller), (0x1e11970, 0x1e1256d, caller),
        (caller, site, a), (caller, 0x2d8ec61, 0x27d74b0),
        (a, 0x27c7e8b, KEY), (a, 0x27c7ebe, VALUE),
        (VALUE, 0x1dbe0d1, 0x1ecafc0), (0x1de0150, 0x1de03a2, 0x1ecafc0),
        (0x27d74b0, 0x27d7567, 0x1de0150)
    ]:
        edge(t, src, pos, dst)
        print('edge', hex(src), hex(pos), hex(dst))
    for pos, label in [
        (0x1e126d2, b'struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements'),
        (0x1ecb7e3, b'struct UnvalidatedReferenceOracleConfigChange with 5 elements')
    ]:
        desc = lea(t, pos)
        if not (t.read(desc+8, 8) == struct.pack('<Q', len(label))):
            raise AssertionError()
        if not (t.read(t.rel[desc], len(label)) == label):
            raise AssertionError()
        print('label', hex(pos), hex(desc), hex(t.rel[desc]), label)
    for pos, code in [
        (0x27c7e16, '49bf0100000000000080'),
        (0x27c7e98, '48f7d80f808f0000004c39fd0f84d2000000'),
        (0x27c7ec8, '4883f8020f84b1000000'), (0x27c7fd0, '4983c648'),
        (0x27c7fdd, '4885f67409'), (0x27c7fef, '4885f67edc')
    ]:
        if not (t.read(pos, len(code)//2) == bytes.fromhex(code)):
            raise AssertionError()
        print('branch or constant', hex(pos), code)
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]

    objects.extend(c.Obj(p) for p in args.deps.glob('map_rows_bin-*.alt_state_decode-*.rcgu.o.rcgu.o'))

    objects.extend(c.Obj(p) for p in args.deps.glob('map_rows_bin-*.serde_json-*.rcgu.o.rcgu.o'))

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


    obj, fn, name, target, rel, result, eh, counts, literals = compare(a, n, 'visit_map')
    if not (PAIR in name and MAP in name and b'duplicate key' in literals):
        raise AssertionError()
    want = [KEY, VALUE, GROW, BUILD, FREE, FREE, FREE, 0x5f7454, CUSTOM,
            ROW, VECTOR, RESUME, FREE, VECTOR, RESUME, VECTOR, RESUME]
    bound = bindings(t, obj, fn, a, target, want)
    for dst in [GROW, BUILD, ROW, VECTOR]:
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
    ko, key = follow(obj, fn, target, a, KEY, 265, 'next_key_seed')
    vo, val = follow(obj, fn, target, a, VALUE, 183, 'next_value_seed')
    if not ('alloc::string::String' in bound[0]['symbol']):
        raise AssertionError()
    if not ('UnvalidatedReferenceOracleConfigChange' in bound[1]['symbol']):
        raise AssertionError()
    follow(ko, key, t.read(KEY, 265), KEY, 0x1db9350, 355, 'has_next_key')
    miss(vo, val, VALUE, 0x1ecafc0, 'deserialize')
    miss(vo, val, VALUE, 0x1d75420, 'peek_error')
    for addr, f, loc in [(KEY, key, 0x6433610), (VALUE, val, 0x64229e8)]:
        [off] = [off for off, k, sym, add in f[2] if k == 2 and add == -4]
        if not (addr + off + 4 + struct.unpack('<i', t.read(addr+off, 4))[0] == loc):
            raise AssertionError()
        if not (t.read(loc+8, 16) == struct.pack('<QII', 60, 570, 9)):
            raise AssertionError()
        if not (t.read(t.rel[loc], 60).endswith(b'serde_json/src/read.rs')):
            raise AssertionError()
        print('target Location', hex(loc), hex(t.rel[loc]), 'serde_json/src/read.rs 570:9')
    if not (t.rel[0x64e08f8] == 0x5c56b60):
        raise AssertionError()
    [(off, kind, sym, add)] = [r for r in key[2] if r[0] == 0x1db9a54-KEY]
    if not ((kind, add) == (9, -4)):
        raise AssertionError()
    if not (KEY + off + 4 + struct.unpack('<i', t.read(KEY+off, 4))[0] == 0x64e08f8):
        raise AssertionError()
    _, parser = resolve(ko, sym)
    if not ('StrRead' in parser[0] and len(parser[1]) != t.fde[0x5c56b60]-0x5c56b60):
        raise AssertionError()
    print('unmatched', hex(0x5c56b60), c.demangle([parser[0]])[0], len(parser[1]),
          sha(parser[1]), 619, sha(t.read(0x5c56b60, 619)))

    # Check the sibling sequence path in this build without registering it twice.
    seq_obj, seq, _, body = compare(0x27d74b0, 675, 'visit_seq')[:4]
    bindings(t, seq_obj, seq, 0x27d74b0, body, [
        GROW, 0x1de0150, FREE, FREE, BUILD, 0x5f7454, CUSTOM, ROW, VECTOR, RESUME, VECTOR, RESUME])
    if not (resolve(seq_obj, seq[2][4][2]) == resolve(obj, fn[2][3][2])):
        raise AssertionError()
    print('sibling shares builder, excluded from census')
    for shifted in (a-1, a+1):
        if not (not c.byte_progress.compare(fn[1], t.read(shifted, n), rel)['relocation_qualified']):
            raise AssertionError()
    probes = [pos-a for pos in [a, 0x27c7e18, 0x27c7e9c, 0x27c7ea5, 0x27c7ecb,
                               0x27c7fd3, 0x27c7fe0, 0x27c7ff2, 0x27c80ab]]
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
                     symbol='SetReferenceOracleConfig string map SmallMap::visit_map ' + MAP,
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
