"""RE-001 #3906. Verify EvmUserState map readers against node #115."""
import argparse
import io
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-precompile-map-27fb8e0'))
from replay import GOT, c, edge, fde_extents, sha, unwind

ARRAY = 'rmp_serde::decode::SeqAccess'
BYTE = 'serde_core::de::value::SeqDeserializer'
JSON = 'serde_json::de::SeqAccess'
MAP = 'serde_json::de::MapAccess'
LAYOUT = 'map_rows::User, map_rows::EvmUserState'

# Size, dispatcher FDE, call site, access and ordered relocation destinations.
GROW, FREE, BUILD = 0x64e6638, 0x64df4a0, 0x2da1b00
ERROR = 0x5f7454
RESUME = 0x63f0a50
CASES = {
    0x27c94d0: (755, 0x2d6ab80, 0x2d6adb5, MAP,
                [0x1db9350, 0x285f6c0, 0x1dbab50, GROW, BUILD, FREE, ERROR, 0x2e322d0]),
    0x27d36e0: (711, 0x18c08a0, 0x18c0d98, BYTE,
                [0x64df480, 0x64df498, 0x26482a0, GROW, BUILD, FREE, ERROR,
                 0x18bdb30, 0x642e2b8, 0x64df520]),
    0x27dd4c0: (740, 0x18c08a0, 0x18c0a83, ARRAY,
                [0x64df480, 0x1993300, GROW, BUILD, FREE, ERROR, 0x18bdb30, 0x64df498]),
    0x280eed0: (504, 0x2d6ab80, 0x2d6ac71, JSON,
                [0x1dd2b70, GROW, FREE, BUILD, ERROR, 0x2e322d0]),
}
SLOTS = {**GOT, GROW: 0x43bbe90}
HELPERS = (0x1db9350, 0x285f6c0, 0x1dbab50, 0x26482a0, 0x1993300)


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
    want = CASES[a][4] + [FREE, RESUME]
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


def check_variants(t, deps, symbols, control):
    # Look up these two helpers by the actual relocation symbol, including
    # the reader type. They are outside the four registered extents.
    pending = {symbols[a]: a for a in (BUILD, 0x1dd2b70)}
    for path in c.objects(deps, 'map_rows'):
        obj = c.Obj(path)
        for fn in obj.funcs:
            if 'EvmUserState' not in fn[0]:
                continue
            name = c.demangle([fn[0]])[0]
            if name not in pending:
                continue
            a = pending.pop(name)
            src = fn[1]
            size = t.fde[a] - a
            print('helper probe', hex(a), 'source', len(src), 'target', size, sha(src))
            if a == BUILD:
                if not (len(src) == 760 and size == 441):
                    raise AssertionError()
                continue
            if not (len(src) == size):
                raise AssertionError()
            dst = t.read(a, size)
            mask = {off + i for off, *_ in fn[2] for i in range(4)}
            diff = [(i, x, y) for i, (x, y) in enumerate(zip(src, dst)) if x != y and i not in mask]
            comp = c.byte_progress.compare(src, dst, c.rows_for(fn))
            print('JSON element', comp['raw_equal_bytes'], 'raw', comp['equal_non_relocation_bytes'],
                  'of', comp['non_relocation_bytes'], 'unmasked differences', diff)
            if not (not c.operand_check(t, obj, fn, a)[1]):
                raise AssertionError()
            if control:
                if not ('SliceRead' in name and not comp['relocation_qualified']):
                    raise AssertionError()
                if not (len(diff) == 7 and all(x in (56, 57) and y == x + 16 for _, x, y in diff)):
                    raise AssertionError()
            else:
                if not ('StrRead' in name and comp['relocation_qualified'] and not diff):
                    raise AssertionError()
    if not (not pending):
        raise AssertionError()


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    edge(t, 0x1dbab50, 0x1dbabdd, 0x1f16c30)
    edge(t, 0x1dd2b70, 0x1dd2ded, 0x1f16c30)
    edge(t, 0x1993300, 0x19937e9, 0x18f40c0)
    if not (0x1f17491 + struct.unpack('<i', t.read(0x1f1748d, 4))[0] == 0x6425e50):
        raise AssertionError()
    if not (c.expecting(t, 0x6425e50)[0].startswith(b'struct EvmUserState')):
        raise AssertionError()
    for site, key in [(0x1f174b1, b'T'), (0x1f174ba, b'b'), (0x1f174c3, b'g'), (0x1f174cc, b't'),
                      (0x18f554f, b'T'), (0x18f5558, b't'), (0x18f5561, b'g'), (0x18f556a, b'b')]:
        dst = site + 7 + struct.unpack('<i', t.read(site + 3, 4))[0]
        if not (t.read(dst, 1) == key):
            raise AssertionError()
    if not (t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    if not (t.read(0x27dd4d9, 6) == bytes.fromhex('81fd') + struct.pack('<I', (1 << 20) // 56)):
        raise AssertionError()
    if not (t.read(0x27dd4f2, 4) == bytes.fromhex('4c6bfb38')):
        raise AssertionError()
    if not (t.read(0x2da1b49, 27) == bytes.fromhex(
        'f30f6f01 f30f6f4938 660f74c8 660f6e4110 660f6e5148 4883c138')):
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
    check_variants(t, args.deps, symbols, args.slice_control)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode changes and redirected growth controls passed')
    if args.slice_control:
        if not (not args.write and (HERE / 'bodies.bin').read_bytes() == pool):
            raise AssertionError()
        return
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
    parser.add_argument('--slice-control', action='store_true')
    run(parser.parse_args())
