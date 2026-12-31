"""RE-010 #3919. Bind two derived JSON readers to node #115 with the matcher of the struct-reader packet."""
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent.relative_to(ROOT)
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uw
import vaults_registry_i3925 as registry

BASE = ROOT / 'research/work-items/RE-002-node115-elf-json-struct-readers'
spec = importlib.util.spec_from_file_location('json_struct_readers', BASE / 'replay.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest = base.require, base.digest

READERS = {0x1f79e50: ('first', 'Reserves'), 0x40fc190: ('second', 'Reserves')}
# Functions of these maps that the older packet does not call.
NEW = {('first', '<SmallMap<u64, [u64; 22: usize]> as Deserialize>::deserialize::<&mut Deserializer<StrRead>>'): 0x2d86d50,
       ('second', '<SmallMap<u64, [u64; 22: usize]> as Deserialize>::deserialize::<&mut Deserializer<StrRead>>'): 0x3c75e50}
SHARD = 'research/byte-windows/fp-exchange.json'


def compiled(directory, kind):
    """Every reader of the struct, controls included, and the functions that write the names."""
    rows = [m for m in base.Objects(directory / kind / 'objects').functions()]
    mine = [m for m in rows if m['role'].startswith(base.READER)
            and re.search(r'<(at_(1f79e50|40fc190)::)?Reserves as', m['role'])]
    names = {r for m in mine for r in base.names_of(m)}
    require(not any('unread' in f for m in mine for f in m['fields']), 'every constant is read')
    return mine, [m for m in rows if m['role'] in names]


def frames(directory, kind):
    """Unwind records of the readers by stated address."""
    out = {}
    for path in (directory / kind / 'objects').glob('*.o'):
        obj = uw.Object(path.read_bytes())
        for names, section, at, size in obj.functions():
            for name in names:
                m = re.search(r'deserialize_struct.*10at_([0-9a-f]{7})', name)
                if m and int(m[1], 16) in READERS and size > 1000:
                    out[int(m[1], 16)] = obj.frame(section, at)
    return out


def check(directory):
    image, node = base.Image(), uw.load_target()
    known = {(c['crate'], c['role']): c['targets'] for c in json.loads((BASE / 'records.json').read_bytes())['calls']}
    models, records = [], []
    for kind in ('first', 'second'):
        mine, naming = compiled(directory, kind)
        unwind = frames(directory, kind)
        for m in sorted(mine, key=lambda m: m['role']):
            size, start = len(m['body']) // 2, base.stated(m['role'])
            if start is None:
                title = re.search(r'<(\w+) as Deserialize>', m['role'])[1]
                print('control', kind, title, size, digest(bytes.fromhex(m['body']))[:16])
                for at, (k, name) in READERS.items():
                    if (k, name) == (kind, title):
                        code = image.read(at, image.fdes[at] - at, '.text')
                        require(base.match(m, code, at, image) is None, 'the control is another function')
                continue
            require(READERS[start][0] == kind and image.fdes[start] - start == size, 'extent')
            code = image.read(start, size, '.text')
            hits = [a for a, end in image.fdes.items() if end - a == size
                    and base.match(m, image.read(a, size, '.text'), a, image) is not None]
            require(hits == [start], f'one place: {[hex(a) for a in hits]}')
            edges = base.match(m, code, start, image)
            title = {base.text_of(n) for role, dest in edges if role in base.names_of(m) for n in naming
                     if n['role'] == role and base.match(n, image.read(dest, image.fdes[dest] - dest, '.text'), dest, image) is not None}
            require(title == {'struct ' + READERS[start][1]}, 'struct name')
            print(hex(start), size, *title)
            fresh = {}
            for role, dest in sorted(set(edges)):
                if (kind, role) in known:
                    require(dest in known[kind, role], f'{role} at {dest:#x}')
                else:
                    fresh.setdefault(role, set()).add(dest)
            for role, dests in fresh.items():
                require(len(dests) == 1 and NEW.get((kind, role), *dests) in dests, f'{role} {dests}')
                print('  only here', *map(hex, dests), role)
            print('  calls and tables', len(edges), 'agree with the older packet', len({r for r, _ in edges if (kind, r) in known}))
            require(not uw.differences(unwind[start], node.frame(start)), 'unwind record')
            fixed = {f['offset'] + j for f in m['fields'] for j in range(4)}
            body = bytes.fromhex(m['body'])
            for i in range(size):
                if i not in fixed:
                    bad = code[:i] + bytes([code[i] ^ 1]) + code[i+1:]
                    require(not base.maps.same(m, bad), 'changed byte')
            moved = 0
            for f in m['fields']:
                if f.get('role') == '_Unwind_Resume':
                    continue
                value, = struct.unpack_from('<i', code, f['offset'])
                bad = bytearray(code)
                struct.pack_into('<i', bad, f['offset'], value + 0x10000)
                try:
                    found = base.match(m, bytes(bad), start, image)
                except (KeyError, ValueError):
                    found = None
                moved += found is None or found != edges
            require(moved >= len(m['fields']) - 2, f'moved operands {moved} of {len(m["fields"])}')
            raw = sum(a == b for a, b in zip(code, body))
            print('  raw', raw, 'outside', size - len(fixed), 'of', len(m['fields']), 'fields; unwind and LSDA equal; moved operands', moved)
            records.append(dict(start=start, end=start + size, model=len(models), title=title.pop(), raw_equal=raw,
                                outside=size - len(fixed), sha256=digest(code), body_sha256=digest(body)))
            models.append(m)
    require({r['start'] for r in records} == set(READERS), 'two readers')
    return dict(target_sha256=base.SHA, models=models, records=records)


def main():
    proof = check(Path(sys.argv[1]))
    bodies, records = HERE / 'bodies.bin', HERE / 'records.json'
    files = {bodies: b''.join(bytes.fromhex(m['body']) for m in proof['models']),
             records: (json.dumps(proof, separators=(',', ':'), sort_keys=True) + '\n').encode()}
    if '--record' in sys.argv:
        for path, data in files.items():
            path.write_bytes(data)
    require(all(path.read_bytes() == data for path, data in files.items()), 'packet drift')
    rows, at = [], 0
    for r in proof['records']:
        size = r['end'] - r['start']
        rows.append(dict(id=f'node115-i3919-json-{r["start"]:x}', component='exchange', target='node115',
                         start=r['start'], end=r['end'], label=f'Derived JSON reader of {r["title"]} ({r["start"]:#x})',
                         target_body_sha256=r['sha256'],
                         source=dict(path=str(bodies), encoding='binary', offset=at, length=size, body_sha256=r['body_sha256']),
                         source_kind='Independent Rust 1.95.0 layout model',
                         boundary_basis='Complete #115 FDE, STT_FUNC, struct name written by the visitor, key and panic location constants',
                         evidence=str(records), relocations=dict(path=str(records), pointer=['models', r['model'], 'fields'])))
        at += size
    if '--register' in sys.argv:
        registry.upsert_windows(rows, shard=SHARD, evidence={str(p): digest(d) for p, d in files.items()})
    if '--record' not in sys.argv:
        found = json.loads((ROOT / SHARD).read_text())['windows']
        require(all(row in found for row in rows), 'registered windows')


if __name__ == '__main__':
    main()
