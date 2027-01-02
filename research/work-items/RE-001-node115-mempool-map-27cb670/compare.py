"""RE-001 #3906. Verify mempool map readers against node #115."""
import argparse
import io
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-precompile-map-27fb8e0'))
from replay import GOT, c, edge, fde_extents, sha, unwind

BYTE = 'serde_core::de::value::SeqDeserializer'
JSON = 'serde_json::de::SeqAccess'
MAP = 'rmp_serde::decode::MapAccess'
LAYOUT = ('alt_evm_primitives::Address, alloc::vec::Vec<(alt_evm_decode::state::Time, '
          'alt_evm_decode::node::TransactionSigned)>')

# Size, dispatch FDE, call site, access and relocation destinations in object order.
GROW, FREE, BUILD = 0x64e65e8, 0x64df4a0, 0x2daa670
ERROR, DROP, PANIC, RESUME = 0x5f7454, 0x2303430, 0x64df4c0, 0x63f0a50
CLEANUP = [0x277a460, PANIC, DROP, FREE, RESUME, PANIC, 0x277b0b0, RESUME, PANIC]
CASES = {
    0x27cb670: (1054, 0x1b33860, 0x1b33995, MAP,
                [0x64df480, 0x1b772a0, 0x19ad2c0, GROW, BUILD, DROP, FREE,
                 ERROR, 0x18bdb30, 0x64df498]),
    0x27d8150: (832, 0x1b33860, 0x1b33d58, BYTE,
                [0x64df480, 0x64df498, 0x264b590, GROW, BUILD, DROP, FREE,
                 ERROR, 0x18bdb30, 0x642e2b8, 0x64df520]),
    0x2810790: (638, 0x2d83c40, 0x2d83d31, JSON,
                [0x1de8cc0, GROW, DROP, FREE, BUILD, ERROR, 0x2e322d0]),
}
SLOTS = {**GOT, GROW: 0x43bc3d0}
HELPERS = (0x1b772a0, 0x19ad2c0, 0x264b590, 0x1de8cc0, DROP, 0x277a460, 0x277b0b0)


def imports(t):
    elf = c.ELFFile(io.BytesIO(t.raw))
    table = elf.get_section_by_name('.rela.plt')
    [rel] = [r for r in table.iter_relocations() if r['r_offset'] == 0x64ee178]
    if not (rel['r_info_type'] == 7 and rel['r_addend'] == 0):
        raise AssertionError()
    if not (elf.get_section(table['sh_link']).get_symbol(rel['r_info_sym']).name == '_Unwind_Resume'):
        raise AssertionError()
    if not (t.read(RESUME, 6) == b'\xff\x25' + struct.pack('<i', 0x64ee178 - RESUME - 6)):
        raise AssertionError()


def operands(t, obj, fn, a, target):
    want = CASES[a][4] + CLEANUP
    names = [s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.') for _, _, s, _ in fn[2]]
    result = []
    for r, sym, dst in zip(c.rows_for(fn), c.demangle(names), want, strict=True):
        off = r['offset']
        if not (a + off + 4 + struct.unpack_from('<i', target, off)[0] == dst):
            raise AssertionError()
        if not (r['addend'] == -4):
            raise AssertionError()
        if dst in SLOTS:
            if not (r['type'] == 9 and t.rel[dst] == SLOTS[dst] and t.rel[dst] in t.fde):
                raise AssertionError()
            r['pointee'] = hex(t.rel[dst])
        elif dst in (0x5f7454, 0x642e2b8):
            if not (r['type'] == 2):
                raise AssertionError()
            sym = {0x5f7454: 'duplicate key',
                   0x642e2b8: 'serde_core count overflow Location'}[dst]
        elif dst == RESUME:
            if not (r['type'] == 4 and sym == '_Unwind_Resume'):
                raise AssertionError()
        else:
            if not (r['type'] == 4 and dst in t.fde):
                raise AssertionError()
        result.append(dict(r, symbol=sym, destination=hex(dst)))
    return result


def helper_checks(t, found, symbols):
    # Compare only the actual called object symbols. No extra windows.
    for a in HELPERS:
        matches = set()
        for obj, fn in found.get(a, []):
            if c.demangle([fn[0]])[0] != symbols[a]:
                continue
            if not (not c.operand_check(t, obj, fn, a)[1]):
                raise AssertionError()
            result = c.byte_progress.compare(fn[1], t.read(a, len(fn[1])), c.rows_for(fn))
            if not (result['relocation_qualified']):
                raise AssertionError()
            matches.add((sha(fn[1]), len(fn[1]), result['raw_equal_bytes']))
        [(digest, size, raw)] = matches
        print('helper', hex(a), size, 'raw', raw, 'sha256', digest)


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    for site in (0x1bd6c05, 0x1bd6e5d):
        edge(t, 0x1bd6460, site, 0x1b33860)
    for site in (0x1e84c64, 0x1e84d4f):
        edge(t, 0x1e848c0, site, 0x2d83c40)
    if not (0x1e853d0 + struct.unpack('<i', t.read(0x1e853cc, 4))[0] == 0x6424c50):
        raise AssertionError()
    if not (c.expecting(t, 0x6424c50)[0].startswith(b'struct Mempool')):
        raise AssertionError()
    for addr in (0x5c92c5, 0x5d292f):
        if not (t.read(addr, 64).startswith(b'address_to_txslenstruct Mempool with 2 elements')):
            raise AssertionError()
    for start in (DROP, 0x277a460):
        edge(t, start, start + 0x30, 0x23001a0)
        if not (t.read(start + 0x16, 4) == bytes.fromhex('488d7b10')):
            raise AssertionError()
        if not (t.read(start + 0x43, 7) == bytes.fromhex('4869f0') + struct.pack('<I', 352)):
            raise AssertionError()
    edge(t, 0x277b0b0, 0x277b0dd, DROP)
    edge(t, BUILD, 0x2daa70d, DROP)
    if not (t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    if not (t.read(0x27cb68a, 7) == bytes.fromhex('4181fd') + struct.pack('<I', (1 << 20) // 48)):
        raise AssertionError()
    if not (t.read(0x27d8176, 6) == bytes.fromhex('483d') + struct.pack('<I', (1 << 20) // 48)):
        raise AssertionError()
    symbols = {}
    t.bylen.clear()
    for a in (*CASES, *HELPERS):
        t.bylen[t.fde[a] - a].append(a)
    found = c.candidates(t, args.deps, 'map_rows')
    pool, rows = bytearray(), []
    for a, (size, caller, site, access, _) in CASES.items():
        edge(t, caller, site, a)
        [(obj, fn)] = found[a]
        name = c.demangle([fn[0]])[0]
        if not (name.startswith(f'<small_map::de::MapVisitor<{LAYOUT}>') and access in name):
            raise AssertionError()
        method = 'visit_map' if access == MAP else 'visit_seq'
        if not (f'::{method}::' in name):
            raise AssertionError()
        b = fn[1]
        if not (a >= 0x27c7750 and a < 0x28182e0):
            raise AssertionError()
        if not (size == len(b) and frames[a]['end'] == t.fde[a] == a + size):
            raise AssertionError()
        target = t.read(a, size)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in literals):
            raise AssertionError()
        rel = operands(t, obj, fn, a, target)
        for r in rel:
            dst = int(r['destination'], 16)
            if not (symbols.setdefault(dst, r['symbol']) == r['symbol']):
                raise AssertionError()
        if not (not any(b[off:off+4] != bytes(4) for off, *_ in fn[2])):
            raise AssertionError()
        comp = c.byte_progress.compare(b, target, rel)
        if not (comp['relocation_qualified']):
            raise AssertionError()
        if not (not c.byte_progress.compare(b, bytes([target[0]^1])+target[1:], rel)['relocation_qualified']):
            raise AssertionError()
        changed = bytearray(target)
        changed[next(r['offset'] for r in rel if r['destination'] == hex(GROW))] ^= 1
        if not (c.byte_progress.compare(b, changed, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            operands(t, obj, fn, a, changed)
        except AssertionError:
            pass
        else:
            raise ValueError('redirected growth accepted')
        eh = unwind(t, obj, fn, frames[a])
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol=f'SmallMap<{LAYOUT}>::{method} layout probe ({access})',
                         body_sha256=sha(b), target_body_sha256=sha(target), offset=len(pool),
                         raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp,
                         operands=dict(counts), relocations=rel, unwind=eh))
        print(hex(a), hex(t.fde[a]), access, size, 'raw', comp['raw_equal_bytes'],
              'non-reloc', comp['equal_non_relocation_bytes'], 'fields', len(rel),
              'LSDA', len(eh['lsda_hex'])//2)
        pool.extend(b)
    helper_checks(t, found, symbols)
    if not (symbols[DROP] == symbols[0x277a460]):
        raise AssertionError()
    builders = set()
    for path in c.objects(args.deps, 'map_rows'):
        obj = c.Obj(path)
        for fn in obj.funcs:
            if 'build' in fn[0] and 'TransactionSigned' in fn[0]:
                if c.demangle([fn[0]])[0] == symbols[BUILD]:
                    builders.add((len(fn[1]), sha(fn[1])))
    [(length, digest)] = builders
    if not (length == 874 and t.fde[BUILD] - BUILD == 543):
        raise AssertionError()
    print('unmatched builder', hex(BUILD), 'source', length, 'target', 543, digest)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode changes and redirected growth controls passed')
    for filename, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / filename).write_bytes(data)
        else:
            if not ((HERE / filename).read_bytes() == data):
                raise AssertionError(filename)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
