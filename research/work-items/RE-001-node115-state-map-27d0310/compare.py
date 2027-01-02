"""RE-001 #3906. Two state row layouts, with separately bound reader paths."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-precompile-map-27fb8e0'))
from replay import GOT, c, edge, fde_extents, sha, unwind

# FDE -> dispatcher, call, per-element reader, layout, access
CASES = {
    0x27cc330: (0x2d95a40, 0x2d95c75, 0x1dbc510, 'DeployerState', 'object'),
    0x27d0310: (0x1976130, 0x1976313, 0x1b73e30, 'DeployerState', 'array'),
    0x27da970: (0x1ba3070, 0x1ba3568, 0x2647be0, 'BookUser', 'bytes'),
    0x27ea170: (0x1976130, 0x1976628, 0x26512e0, 'DeployerState', 'bytes'),
    0x27fcbc0: (0x1ba3070, 0x1ba3253, 0x1925700, 'BookUser', 'array'),
    0x280bf20: (0x2d63b70, 0x2d63c61, 0x1dd3330, 'BookUser', 'json'),
}
SLOTS = {**GOT, 0x64e68a8: 0x43bc210, 0x64e6728: 0x43bc360}
ACCESS = {'object': 'serde_json::de::MapAccess', 'json': 'serde_json::de::SeqAccess', 'array': 'rmp_serde::decode::SeqAccess',
          'bytes': 'serde_core::de::value::SeqDeserializer'}


def operands(t, fn, start, body):
    _, _, reader, layout, access = CASES[start]
    grow, build, drop, row, vec = {
        'DeployerState': (0x64e68a8, 0x2da5720, 0x2301850, 0x2779110, 0x277aa50),
        'BookUser': (0x64e6728, 0x2da4720, 0x22fae90, 0x27758d0, 0x2777da0),
    }[layout]
    clean, resume, free = 0x64df4c0, 0x63f0a50, 0x64df4a0
    want = [0x64df480, 0x64df498, reader, grow, build, drop, free, 0x5f7454, 0x18bdb30]
    if access == 'json':
        want = [reader, grow, drop, free, build, 0x5f7454, 0x2e322d0]
    if access == 'object':
        want = [0x1db9350, 0x285f6c0, reader, grow, drop, free, build, 0x5f7454, 0x2e322d0]
    if access == 'bytes':
        want += [0x642e2b8, 0x64df520, drop, free, resume, clean, row, vec, resume, clean, clean]
    else:
        want += [row, clean, drop, free, resume, clean, vec, resume, clean]
    result = []
    for r, address in zip(c.rows_for(fn), want, strict=True):
        off = r['offset']
        actual = start + off + 4 + struct.unpack_from('<i', body, off)[0]
        if not (actual == address and r['addend'] == -4):
            raise AssertionError()
        if actual in SLOTS:
            if not (r['type'] == 9 and t.rel[actual] == SLOTS[actual] and t.rel[actual] in t.fde):
                raise AssertionError()
            r['pointee'] = hex(t.rel[actual])
        elif actual in (0x5f7454, 0x642e2b8):
            if not (r['type'] == 2):
                raise AssertionError()
        else:
            if not (r['type'] == 4 and (actual in t.fde or actual == resume)):
                raise AssertionError()
        del r['symbol']
        result.append(dict(r, destination=hex(actual)))
    return result


def run(args):
    t = c.Target()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    edge(t, 0x1dbc510, 0x1dbc5a7, 0x1ecec00)
    if not (t.read(0x5d4e9b, 48).startswith(b'atndovnmsdstruct DeployerState with 5 elements')):
        raise AssertionError()
    edge(t, 0x1b73e30, 0x1b74346, 0x19968d0)
    edge(t, 0x1c1e610, 0x1c1f32c, 0x1976130)
    edge(t, 0x1b68ce0, 0x1b6938c, 0x1ba3070)
    if not (t.read(0x5cb851, 48).startswith(b'atndovnmsdstruct DeployerState with 5 elements')):
        raise AssertionError()
    if not (t.read(0x5c876e, 11) == b'user_states'):
        raise AssertionError()
    if not (t.read(0x642e2c0, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    t.bylen.clear()
    for a in CASES:
        t.bylen[t.fde[a]-a].append(a)
    found = c.candidates(t, args.deps, 'state_rows')
    pool, rows = bytearray(), []
    print('node115', c.SHA)
    for a, (caller, site, _, layout, access) in CASES.items():
        edge(t, caller, site, a)
        [(obj, fn)] = found[a]
        name = c.demangle([fn[0]])[0]
        if not ('MapVisitor<state_rows::User, state_rows::' + layout + '>' in name):
            raise AssertionError()
        method = 'visit_map' if access == 'object' else 'visit_seq'
        if not (f'::{method}::' in name and ACCESS[access] in name):
            raise AssertionError()
        b = fn[1]
        if not (frames[a]['end'] == t.fde[a] == a + len(b)):
            raise AssertionError()
        target = t.read(a, len(b))
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad and b'duplicate key' in literals):
            raise AssertionError()
        rel = operands(t, fn, a, target)
        comp = c.byte_progress.compare(b, target, rel)
        if not (comp['relocation_qualified']):
            raise AssertionError()
        if not (not c.byte_progress.compare(b, bytes([target[0]^1])+target[1:], rel)['relocation_qualified']):
            raise AssertionError()
        changed = bytearray(target)
        changed[rel[0]['offset']] ^= 1
        if not (c.byte_progress.compare(b, changed, rel)['relocation_qualified']):
            raise AssertionError()
        try:
            operands(t, fn, a, changed)
        except AssertionError:
            pass
        else:
            raise ValueError('changed displacement accepted')
        eh = unwind(t, obj, fn, frames[a])
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol=f'SmallMap::{method} {layout} layout probe ({access})',
                         body_sha256=sha(b), target_body_sha256=sha(target), offset=len(pool),
                         raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp,
                         operands=dict(counts), relocations=rel, unwind=eh))
        print(hex(a), layout, access, len(b), 'raw', comp['raw_equal_bytes'],
              'non-reloc', comp['equal_non_relocation_bytes'], 'fields', len(rel),
              'LSDA', len(eh['lsda_hex'])//2)
        pool.extend(b)
    doc = dict(target_sha256=c.SHA, crate='state_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'pool sha256', sha(pool))
    print('CFI, LSDA, opcode changes and redirected operand controls passed')
    for name, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        else:
            if not ((HERE / name).read_bytes() == data):
                raise AssertionError(name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
