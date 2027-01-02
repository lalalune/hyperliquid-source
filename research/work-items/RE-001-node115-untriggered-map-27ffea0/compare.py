"""RE-001 #3906. Verify untriggered order map readers against node #115."""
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
LAYOUT = 'alt_state_decode::Oid, alt_state_decode::book::UntriggeredOrder<alt_state_decode::book::PerpMarket>'

# Size, dispatcher FDE and call site, element reader, access.
CASES = {
    0x27d4000: (648, 0x2d59440, 0x2d59531, 0x1dd1840, JSON),
    0x27ffea0: (929, 0x18ed510, 0x18ed6f3, 0x19f7790, ARRAY),
    0x28010b0: (956, 0x18ed510, 0x18eda08, 0x2650050, BYTE),
}
SLOTS = {**GOT, 0x64e67c0: 0x43bc130, 0x64e6890: 0x43bc130}
COPY = 0x64df508
RESUME = 0x63f0a50


def imports(t):
    elf = c.ELFFile(io.BytesIO(t.raw))
    for sec, slot, kind, name in [('.rela.dyn', COPY, 6, 'memcpy'),
                                  ('.rela.plt', 0x64ee178, 7, '_Unwind_Resume')]:
        table = elf.get_section_by_name(sec)
        [rel] = [r for r in table.iter_relocations() if r['r_offset'] == slot]
        if not (rel['r_info_type'] == kind and rel['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section(table['sh_link']).get_symbol(rel['r_info_sym']).name == name):
            raise AssertionError()
    if not (t.read(RESUME, 6) == b'\xff\x25' + struct.pack('<i', 0x64ee178 - RESUME - 6)):
        raise AssertionError()


def operands(t, obj, fn, a, target, reader, access, grow, build):
    free = 0x64df4a0
    if access == JSON:
        want = [COPY, reader, grow, free, free, build, 0x5f7454, 0x2e322d0]
    else:
        want = [0x64df480] + ([0x64df498] if access == BYTE else [])
        want += [COPY, reader, grow, build, free, free, 0x5f7454, 0x18bdb30]
        want += [0x642e2b8, 0x64df520] if access == BYTE else [0x64df498]
    want += [0x27838c0, 0x2778ed0, RESUME, 0x2778ed0, RESUME]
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
        elif dst == COPY:
            if not (r['type'] == 9 and sym == 'memcpy'):
                raise AssertionError()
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


def helper_checks(t, found, symbols, helpers):
    # Compare only the actual called object symbols. No extra windows.
    for a in helpers:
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


def builder_check(t, deps, symbol, builder):
    builders = set()
    for path in c.objects(deps, 'map_rows'):
        for fn in c.Obj(path).funcs:
            if 'build' in fn[0] and 'UntriggeredOrder' in fn[0] and c.demangle([fn[0]])[0] == symbol:
                builders.add((len(fn[1]), sha(fn[1])))
    [(length, digest)] = builders
    if not (length == 389 and t.fde[builder] - builder == 557):
        raise AssertionError()
    print('unmatched builder', hex(builder), 'source', length, 'target', 557, digest)


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    edge(t, 0x1a31200, 0x1a315f8, 0x18ed510)
    edge(t, 0x22a3480, 0x22a353f, 0x18ed510)
    edge(t, 0x22a2b50, 0x22a2c3f, 0x2d59440)
    edge(t, 0x19f7790, 0x19f7ef9, 0x17ba230)
    edge(t, 0x1dd1840, 0x1dd19e4, 0x23fc1a0)
    for site, vt in [(0x2650074, 0x6434a50), (0x1dd1a4f, 0x6421af8)]:
        if not (site + 7 + struct.unpack('<i', t.read(site+3, 4))[0] == vt):
            raise AssertionError()
        if not (c.expecting(t, vt)[0].startswith(b'a tuple of size 2')):
            raise AssertionError()
    if not (t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    cap = struct.pack('<I', (1 << 20) // 224)
    if not (t.read(0x27ffeba, 7) == bytes.fromhex('4181ff') + cap):
        raise AssertionError()
    if not (t.read(0x28010d3, 6) == bytes.fromhex('483d') + cap):
        raise AssertionError()
    if not (t.read(0x2d9dee0, 7) == bytes.fromhex('483b91e0000000')):
        raise AssertionError()
    for site, literal in [(0x23fc321, b'TriggerOrder'), (0x23fc42e, b'TrailingStopOrder')]:
        addr = site + 7 + struct.unpack('<i', t.read(site + 3, 4))[0]
        if not (t.read(addr, len(literal)) == literal):
            raise AssertionError()
    if not (t.read(0x2778f35, 5) == bytes.fromhex('4885f67f2d')):
        raise AssertionError()
    if not (t.read(0x2778f62, 5) == bytes.fromhex('4885f67e99')):
        raise AssertionError()
    negative = {JSON: (0x280e570, 0x1dc5ef0), BYTE: (0x27f5810, 0x264f170)}
    compare(args, HERE, t, frames, CASES, LAYOUT, 0x64e67c0, 0x2d9de90,
            negative, 0x64e6890, 0x2d9e0c0)


def compare(args, packet, t, frames, cases, layout, grow, build, negative, other_grow, other_build):
    by_format = sorted(cases.values(), key=lambda row: row[4] == JSON)
    helpers = tuple(case[3] for case in by_format) + (0x2778ed0,)
    symbols = {}
    t.bylen.clear()
    for a in (*cases, *helpers):
        t.bylen[t.fde[a] - a].append(a)
    found = c.candidates(t, args.deps, 'map_rows')
    pool, rows = bytearray(), []
    for a, (size, caller, site, reader, access) in cases.items():
        edge(t, caller, site, a)
        [(obj, fn)] = found[a]
        name = c.demangle([fn[0]])[0]
        if not (name.startswith(f'<small_map::de::MapVisitor<{layout}>') and access in name):
            raise AssertionError()
        method = 'visit_seq'
        if not (f'::{method}::' in name):
            raise AssertionError()
        b = fn[1]
        if not (size == len(b) and frames[a]['end'] == t.fde[a] == a + size):
            raise AssertionError()
        target = t.read(a, size)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in literals):
            raise AssertionError()
        rel = operands(t, obj, fn, a, target, reader, access, grow, build)
        for r in rel:
            dst = int(r['destination'], 16)
            if dst in (reader, grow, build):
                if not (layout in r['symbol']):
                    raise AssertionError()
            if not (symbols.setdefault(dst, r['symbol']) == r['symbol']):
                raise AssertionError()
        comp = c.byte_progress.compare(b, target, rel)
        if not (comp['relocation_qualified']):
            raise AssertionError()
        if not (not c.byte_progress.compare(b, bytes([target[0]^1])+target[1:], rel)['relocation_qualified']):
            raise AssertionError()
        changed = bytearray(target)
        changed[next(r['offset'] for r in rel if r['destination'] == hex(COPY))] ^= 1
        if not (c.byte_progress.compare(b, changed, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            operands(t, obj, fn, a, changed, reader, access, grow, build)
        except AssertionError:
            pass
        else:
            raise ValueError('redirected memcpy accepted')
        # An equal body with a different binding is not another source result.
        if access in negative:
            other, element = negative[access]
            if not (t.fde[other] - other == size):
                raise AssertionError()
            twin = t.read(other, size)
            if not (c.byte_progress.compare(b, twin, rel)['relocation_qualified']):
                raise AssertionError()
            changes = []
            for r in rel:
                off = r['offset']
                dst = other + off + 4 + struct.unpack_from('<i', twin, off)[0]
                if hex(dst) != r['destination']:
                    changes.append(dst)
            if not (changes == [element, other_grow, other_build]):
                raise AssertionError()
            print('excluded', hex(other), 'different destinations', *map(hex, changes))
        eh = unwind(t, obj, fn, frames[a])
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol=f'SmallMap<{layout}>::{method} layout probe ({access})',
                         body_sha256=sha(b), target_body_sha256=sha(target), offset=len(pool),
                         raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp,
                         operands=dict(counts), relocations=rel, unwind=eh))
        print(hex(a), hex(t.fde[a]), access, size, 'raw', comp['raw_equal_bytes'],
              'non-reloc', comp['equal_non_relocation_bytes'], 'fields', len(rel),
              'LSDA', len(eh['lsda_hex'])//2)
        pool.extend(b)
    helper_checks(t, found, symbols, helpers)
    builder_check(t, args.deps, symbols[build], build)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode changes and redirected memcpy controls passed')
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
    run(parser.parse_args())
