"""RE-001 #3906. Verify vault map readers against node #115."""
import argparse
import io
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-precompile-map-27fb8e0'))
from replay import GOT, c, edge, fde_extents, sha, unwind

# Start, size, dispatcher, call site, tuple reader and access type.
CASES = {
    0x27cd4f0: (720, 0x2d8ad00, 0x2d8af35, 0x1dba750, 'serde_json::de::MapAccess'),
    0x27db300: (973, 0x1972980, 0x1972b63, 0x1afa960, 'rmp_serde::decode::SeqAccess'),
    0x27df140: (637, 0x2d8ad00, 0x2d8adf1, 0x1de63f0, 'serde_json::de::SeqAccess'),
    0x2807fa0: (1018, 0x1972980, 0x1972e78, 0x264a5d0, 'serde_core::de::value::SeqDeserializer'),
}
SLOTS = {**GOT, 0x64e6928: 0x43bc670}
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
    reader = CASES[a][3]
    grow, build, drop, free = 0x64e6928, 0x2da9330, 0x2310430, 0x64df4a0
    row, vec, panic = 0x2782480, 0x27840e0, 0x64df4c0
    want = [0x64df480, 0x64df498, COPY, reader, grow, build, drop, free, 0x5f7454, 0x18bdb30]
    if a == 0x27cd4f0:
        want = [COPY, 0x1db9350, 0x285f6c0, reader, COPY, grow, drop, free, build, 0x5f7454, 0x2e322d0]
    if a == 0x27df140:
        want = [COPY, reader, grow, drop, free, build, 0x5f7454, 0x2e322d0]
    if a == 0x2807fa0:
        want += [0x642e2b8, 0x64df520, drop, free, RESUME, panic, row, vec, RESUME, panic, panic]
    else:
        want += [row, panic, drop, free, RESUME, panic, vec, RESUME, panic]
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
            sym = 'duplicate key' if dst == 0x5f7454 else 'serde_core count overflow Location'
        elif dst == RESUME:
            if not (r['type'] == 4 and sym == '_Unwind_Resume'):
                raise AssertionError()
        else:
            if not (r['type'] == 4 and dst in t.fde):
                raise AssertionError()
        result.append(dict(r, symbol=sym, destination=hex(dst)))
    return result


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    edge(t, 0x1dba750, 0x1dba7e1, 0x1ec1710)
    edge(t, 0x1afa960, 0x1afae12, 0x1aec430)
    edge(t, 0x1de63f0, 0x1de66a3, 0x1ec1710)
    edge(t, 0x1ac8460, 0x1ac918e, 0x1972980)
    edge(t, 0x1f7e100, 0x1f7eb28, 0x2d8ad00)
    for addr in (0x5c87bc, 0x5d1e6c):
        if not (t.read(addr, 60).startswith(b'always_close_on_withdrawsstruct Vault with 13 elements')):
            raise AssertionError()
    if not (t.read(0x642e2c0, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    neg = json.loads((HERE / 'negative.json').read_text())
    failed = (HERE / 'negative.bin').read_bytes()
    if not (neg['target_sha256'] == c.SHA and neg['start'] == 0x27cd4f0):
        raise AssertionError()
    if not (sha(failed) == neg['body_sha256'] and len(failed) == 720):
        raise AssertionError()
    original = t.read(neg['start'], len(failed))
    if not (sha(original) == neg['target_body_sha256']):
        raise AssertionError()
    if not (c.byte_progress.compare(failed, original, neg['relocations']) == neg['comparison']):
        raise AssertionError()
    if not (not neg['comparison']['relocation_qualified']):
        raise AssertionError()
    print('Imported User control 0x27cd4f0 rejected, raw', neg['comparison']['raw_equal_bytes'],
          'non-reloc', neg['comparison']['equal_non_relocation_bytes'])
    symbols = {}
    for path in c.objects(args.deps, 'vault_rows'):
        obj = c.Obj(path)
        for fn in obj.funcs:
            if 'MapVisitor' not in fn[0] or 'Vault' not in fn[0] or 'visit_' not in fn[0]:
                continue
            name = c.demangle([fn[0]])[0]
            if not name.startswith('<small_map::de::MapVisitor<vault_rows::User, alt_state_decode::trackers::Vault>'):
                continue
            for key in [v[4] for v in CASES.values()]:
                if key in name:
                    if not (key not in symbols):
                        raise AssertionError()
                    symbols[key] = obj, fn, name
    pool, rows = bytearray(), []
    for a, (size, caller, site, _, access) in CASES.items():
        edge(t, caller, site, a)
        obj, fn, name = symbols[access]
        method = 'visit_map' if a == 0x27cd4f0 else 'visit_seq'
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
                         symbol=f'SmallMap<User, Vault>::{method} 208-byte layout ({access})',
                         body_sha256=sha(b), target_body_sha256=sha(target), offset=len(pool),
                         raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp,
                         operands=dict(counts), relocations=rel, unwind=eh))
        print(hex(a), hex(t.fde[a]), access, size, 'raw', comp['raw_equal_bytes'],
              'non-reloc', comp['equal_non_relocation_bytes'], 'fields', len(rel),
              'LSDA', len(eh['lsda_hex'])//2)
        pool.extend(b)
    doc = dict(target_sha256=c.SHA, crate='vault_rows', windows_total=len(rows),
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
