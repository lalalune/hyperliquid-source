"""RE-001 #3906. Compare the set-valued sequence readers without executing the node."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-pmr-27dc7f0'))
from sets import RESUME, SLOTS, bindings, c, check_helpers, edge, fde_extents, imports, lea, sha, unwind

GROW, BUILD, NEXT, DROP, VECTOR = 0x64e6970, 0x2dad6e0, 0x24415c0, 0x246ec30, 0x2779a20
SLOTS[GROW] = 0x43bc3d0
RMP_MAP = 'MapDeserializer<rmp_serde::decode::Error>'
RMP_SEQ = 'SeqDeserializer<rmp_serde::decode::Error>'
JSON_SEQ = 'SeqDeserializer<serde_json::error::Error>'
CASES = {
    0x27cba90: (923, 0x1fc4410, 0x1fc4561, 0x21e4540, RMP_MAP),
    0x27e5bc0: (890, 0x1fc8bc0, 0x1fc8c75, 0x21eb4f0, JSON_SEQ),
    0x27e66c0: (923, 0x1fc4410, 0x1fc4499, 0x21e74e0, RMP_SEQ),
}


def anchors(t):
    imports(t)
    label = b'liquidator_to_assetsstruct variant LiquidateRequest::Cross with 1 elements'
    for site, chain in [
        (0x21b62cf, (0x21b5920, 0x21b5d5a, 0x2009e20, 0x2009e7c, 0x2125b50, 0x2125b93, 0x1fc4410)),
        (0x213675d, (0x2135e60, 0x21362d6, 0x200aee0, 0x200af35, 0x2128b80, 0x2128bd0, 0x1fc8bc0)),
    ]:
        if not (chain[0] <= site < t.fde[chain[0]]):
            raise AssertionError()
        if not (lea(t, site) == 0x5e75d9 and t.read(0x5e75d9, len(label)) == label):
            raise AssertionError()
        for i in range(0, len(chain)-1, 2):
            edge(t, *chain[i:i+3])
        print('Cross', hex(site), label.decode(), *map(hex, chain))
    edge(t, DROP, 0x246eca6, NEXT)
    edge(t, BUILD, 0x2dad816, NEXT)
    if not (t.read(0x24415fc, 4) == bytes.fromhex('0fb74f36')):
        raise AssertionError()
    if not (t.read(0x24416aa, 5) == bytes.fromhex('be98000000')):
        raise AssertionError()
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()


def compare(args):
    item = 'map_rows::Asset'
    pair = 'alt_state_decode::Address, alloc::collections::btree::set::BTreeSet<' + item + '>'
    packet = HERE
    cases = CASES
    t = c.Target()
    print('node115', c.SHA)
    anchors(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]
    pool, rows, symbols = bytearray(), [], {}
    for a, (size, caller, site, reader, access) in cases.items():
        edge(t, caller, site, a)
        method = 'visit_map' if access == RMP_MAP else 'visit_seq'
        expected = f'<small_map::de::MapVisitor<{pair}> as serde_core::de::Visitor>::{method}::<&mut serde::private::de::content::{access}>'
        [(obj, fn)] = [(obj, fn) for obj in objects for fn in obj.funcs
                       if 'MapVisitor' in fn[0] and len(fn[1]) == size and c.demangle([fn[0]])[0] == expected]
        name = expected
        if not (frames[a]['end'] == t.fde[a] == a + size):
            raise AssertionError()
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in literals):
            raise AssertionError()
        target, body = t.read(a, size), fn[1]
        free, panic = 0x64df4a0, 0x64df4c0
        error = 0x2e322d0 if access == JSON_SEQ else 0x18bdb30
        want = [0x64df480, 0x64df498, GROW, reader, NEXT, free, BUILD, 0x5f7454, error,
                DROP, panic, VECTOR, panic, DROP, RESUME, free, RESUME, panic]
        rel = bindings(t, obj, fn, a, target, want)
        for r, dst in zip(rel, want, strict=True):
            if dst in (reader, GROW, BUILD, NEXT, DROP, VECTOR):
                symbol = r['symbol']
                if dst == reader and access == RMP_MAP:
                    if not ('next_entry_seed' in symbol and 'PhantomData<alt_state_decode::Address>' in symbol):
                        raise AssertionError()
                    if not ('BTreeSet<map_rows::Asset>' in symbol):
                        raise AssertionError()
                else:
                    if not ((item if dst in (NEXT, DROP) else pair) in symbol):
                        raise AssertionError()
                if not (symbols.setdefault(dst, symbol) == symbol):
                    raise AssertionError()
        comp = c.byte_progress.compare(body, target, rel)
        if not (comp['relocation_qualified']):
            raise AssertionError()
        shift, tree = (0x27, 0x1bf) if access == JSON_SEQ else (0x22, 0x1df)
        if not (target[shift:shift+4] == bytes.fromhex('48c1ea') + bytes([6 if access == RMP_MAP else 5])):
            raise AssertionError()
        if not (target[shift+4:shift+11] == bytes.fromhex('4881fa') + struct.pack('<I', (1<<20)//48)):
            raise AssertionError()
        if not (target[tree:tree+5] == bytes.fromhex('488b4c0318')):
            raise AssertionError()
        if not (target[tree+132:tree+136] == bytes.fromhex('4983c630')):
            raise AssertionError()
        if access != JSON_SEQ:
            other = 0x27e66c0 if access == RMP_MAP else 0x27cba90
            cross = c.byte_progress.compare(body, t.read(other, size), rel)
            if not (cross['non_relocation_bytes'] - cross['equal_non_relocation_bytes'] == 3):
                raise AssertionError()
            print('swapped', hex(a), hex(other), '3 non-relocation differences')
        for off in (0, shift+3, shift+7, tree+4, tree+135):
            changed = bytearray(target)
            changed[off] ^= 1
            if not (not c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
                raise AssertionError()
        changed = bytearray(target)
        changed[rel[want.index(BUILD)]['offset']] ^= 1
        if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            bindings(t, obj, fn, a, changed, want)
        except AssertionError:
            pass
        else:
            raise AssertionError('redirected builder accepted')
        eh = unwind(t, obj, fn, frames[a])
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol=f'SmallMap<{pair}>::{method} layout probe ({access})',
                         body_sha256=sha(body), target_body_sha256=sha(target), offset=len(pool),
                         raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp,
                         operands=dict(counts), relocations=rel, unwind=eh))
        print(hex(a), hex(t.fde[a]), hex(site), access, size, 'raw', comp['raw_equal_bytes'],
              'non-reloc', comp['equal_non_relocation_bytes'], 'fields', len(rel),
              'LSDA', len(eh['lsda_hex'])//2)
        pool.extend(body)
    check_helpers(t, objects, symbols, item, (DROP, VECTOR, SLOTS[GROW], 0x21e4540, 0x21e74e0, 0x21eb4f0))
    # Equal length is insufficient for this builder. Preserve the failed comparison.
    [fn] = [fn for obj in objects for fn in obj.funcs if len(fn[1]) == 742
            and c.demangle([fn[0]])[0] == symbols[BUILD]]
    if not (t.fde[BUILD] == BUILD + 742):
        raise AssertionError()
    miss = c.byte_progress.compare(fn[1], t.read(BUILD, 742), c.rows_for(fn))
    if not (not miss['relocation_qualified'] and len(miss['non_relocation_difference_offsets']) == 145):
        raise AssertionError()
    print('builder mismatch', hex(BUILD), json.dumps(miss, sort_keys=True))
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode, shift, capacity, value offset, stride and builder controls passed')
    for filename, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (packet / filename).write_bytes(data)
        else:
            if not ((packet / filename).read_bytes() == data):
                raise AssertionError(filename)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    compare(parser.parse_args())
