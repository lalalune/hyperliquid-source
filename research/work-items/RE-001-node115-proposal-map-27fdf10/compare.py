"""RE-001 #3906. Verify proposal map readers against node #115."""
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
MAP = 'rmp_serde::decode::MapAccess'
JSON = 'serde_json::de::SeqAccess'
PROPOSAL = 'map_rows::L1TxHash, alt_state_decode::Proposal'

# Size, dispatcher FDE and call site, element or value reader, access, layout.
CASES = {
    0x27cb1b0: (1201, 0x1c00f20, 0x1c01055, 0x1ad6690, MAP, PROPOSAL),
    0x27fdf10: (1056, 0x1c00f20, 0x1c01103, 0x1a302f0, ARRAY, PROPOSAL),
    0x2812a90: (783, 0x2d6c060, 0x2d6c151, 0x1dd3ea0, JSON, PROPOSAL),
}
SLOTS = {**GOT, 0x64e68b0: 0x43bc8a0}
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


def operands(t, obj, fn, a, target):
    reader, access = CASES[a][3:5]
    free, panic = 0x64df4a0, 0x64df4c0
    grow, build, drop, row, vec = 0x64e68b0, 0x2da7120, 0x2325030, 0x2783b40, 0x2775ca0
    if access == JSON:
        want = [COPY, reader, grow, drop, free, build, 0x5f7454, 0x2e322d0]
    else:
        want = [0x64df480, COPY]
        if access == MAP:
            want += [0x459370, 0x17c73a0]
        want += [reader, grow, build, drop, free, 0x5f7454, 0x18bdb30, 0x64df498]
    want += [free, RESUME, row, panic, vec, RESUME, panic]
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
        elif dst in (0x5f7454, 0x459370):
            if not (r['type'] == 2):
                raise AssertionError()
            sym = {0x5f7454: 'duplicate key',
                   0x459370: 'L1TxHash'}[dst]
        elif dst == RESUME:
            if not (r['type'] == 4 and sym == '_Unwind_Resume'):
                raise AssertionError()
        else:
            if not (r['type'] == 4 and dst in t.fde):
                raise AssertionError()
        result.append(dict(r, symbol=sym, destination=hex(dst)))
    return result


def key_literal(deps, fn):
    # The metadata for the newtype is emitted in another codegen unit.
    symbol = fn[2][2][2].name
    definitions = []
    for path in c.objects(deps, 'map_rows'):
        with path.open('rb') as f:
            elf = c.ELFFile(f)
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(symbol) or []:
                section = sym['st_shndx']
                if isinstance(section, int):
                    start = sym['st_value']
                    definitions.append(elf.get_section(section).data()[start:start + sym['st_size']])
    if not (definitions == [b'L1TxHash']):
        raise AssertionError()


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    edge(t, 0x182ac30, 0x182b92f, 0x1c00f20)
    edge(t, 0x1d793e0, 0x1d7aa4b, 0x2d6c060)
    edge(t, 0x1a302f0, 0x1a305f8, 0x1ad6690)
    edge(t, 0x1dd3ea0, 0x1dd40a0, 0x1f3b910)
    for addr in (0x5c9ff5, 0x5d36b0):
        if not (t.read(addr, 64).startswith(b'titleendvotesquorumstruct Proposal with 7 elements')):
            raise AssertionError()
    if not (t.read(0x459370, 8) == b'L1TxHash'):
        raise AssertionError()
    if not (t.read(0x27fdf2a, 7) == bytes.fromhex('4181fd') + struct.pack('<I', (1 << 20) // 160)):
        raise AssertionError()
    if not (t.read(0x2da7169, 9) == bytes.fromhex('f30f6f01f30f6f4910')):
        raise AssertionError()
    t.bylen.clear()
    for a in CASES:
        t.bylen[t.fde[a] - a].append(a)
    found = c.candidates(t, args.deps, 'map_rows')
    pool, rows = bytearray(), []
    for a, (size, caller, site, _, access, layout) in CASES.items():
        edge(t, caller, site, a)
        [(obj, fn)] = found[a]
        name = c.demangle([fn[0]])[0]
        if not (name.startswith(f'<small_map::de::MapVisitor<{layout}>') and access in name):
            raise AssertionError()
        method = 'visit_map' if access == MAP else 'visit_seq'
        if not (f'::{method}::' in name):
            raise AssertionError()
        b = fn[1]
        if not (size == len(b) and frames[a]['end'] == t.fde[a] == a + size):
            raise AssertionError()
        target = t.read(a, size)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in literals):
            raise AssertionError()
        rel = operands(t, obj, fn, a, target)
        if access == MAP:
            key_literal(args.deps, fn)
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
            operands(t, obj, fn, a, changed)
        except AssertionError:
            pass
        else:
            raise ValueError('redirected memcpy accepted')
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
        if access == MAP:
            pool.extend(b)
        else:
            # The two sequence visitors are independently registered by p06.
            rows.pop()
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode changes and redirected memcpy controls passed')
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
