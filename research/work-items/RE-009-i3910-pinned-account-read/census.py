"""Static object comparison of two DBCommon::get_pinned instances."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
BASE = ROOT/'research/work-items/RE-009-i3910-account-batch'
spec = importlib.util.spec_from_file_location('batch', BASE/'census.py')
batch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch)
from check import SHA, addresses, one, prior, require, sha, word
import visitor as elf

WINDOW_PREFIX = 'node115-storage-pinned-3d5e960'
START = 0x3d5e960
PEER = 0x2a0d810
CALLS = [0x38c2bfd, 0x3d4876c, 0x3d4889c, 0x3d489e0]


def destinations(windows, dynamic):
    # Cross-check allocator and UTF-8 targets against the batch comparison.
    children = {'rocksdb_readoptions_create': 0x5d34c90, 'rocksdb_get_pinned': 0x5d34e40,
                'rocksdb_readoptions_destroy': 0x5d34d20}
    for sym, a in children.items():
        require(sym in windows[a]['label'], 'FFI symbol')
    for rec in json.loads((BASE/'census.json').read_bytes())['records']:
        for r in rec['bindings']:
            if 'child' in r:
                children[r['symbol']] = r['child']
    slots = {}
    for sym, a in children.items():
        w = windows[a]
        require(sha(elf.read(a, w['end']-a)) == w['target_body_sha256'], 'GOT child')
        slots[sym] = one(i for i, v in dynamic.items() if v == ('relative', a))
    for sym in ['free', 'strlen', 'memcpy']:
        slots[sym] = one(i for i, v in dynamic.items() if v == ('glob', sym))
    return slots


def literal(folder, section):
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as f:
            obj = ELFFile(f)
            sec = obj.get_section_by_name(section)
            if not sec:
                for sym in obj.get_section_by_name('.symtab').get_symbol_by_name(section) or []:
                    if isinstance(sym['st_shndx'], int):
                        require(sym['st_value'] == 0 and sym['st_size'] == 152, 'message symbol')
                        sec = obj.get_section(sym['st_shndx'])
            if sec:
                yield sec.data()


def link(code, start, offset, dest):
    struct.pack_into('<i', code, offset, dest-4-start-offset)


def compare(folder, start, drop, dynamic, slots, plt, strings):
    batch.NAMES[start] = '10get_pinned17h'
    name, eh = one(batch.find(folder, start))
    n = 569 if start == START else 576
    refs, native, body = elf.compare(folder, name, start, n)
    require(len(refs) == 16, 'read field count')
    record = dict(start=start, end=start+n, object_hex=body.hex(), target_body_sha256=sha(native),
                  unwind=batch.check_unwind(folder, name, eh, start, dynamic),
                  bindings=[], relocations=[])
    code = bytearray(body)
    for i, (sym, kind, add) in sorted(refs.items()):
        require(add == -4, 'PC-relative addend')
        if kind == 2:
            if start == START:
                msg = one(literal(folder, sym))
                require(len(msg) == 152 and msg.startswith(b'Unable to create RocksDB read options.')
                        and elf.data.count(msg) == 2, 'read diagnostic')
                strings.extend([elf.data.find(msg), elf.data.rfind(msg)])
                require(all(elf.read(a, 152) == msg for a in strings), 'file offsets to VAs')
                record['diagnostic'] = msg.decode()
            else:
                require(one(literal(folder, sym)) == elf.read(strings[0], 152), 'peer diagnostic')
            record['relocations'].append(dict(offset=i, kind=kind, width=4, addend=add))
            continue
        if kind == 9:
            dest = slots[sym]
        elif sym == '_Unwind_Resume':
            require(kind == 4, 'unwind')
            dest = plt
        else:
            require(kind == 4 and 'drop_in_place' in sym and 'ReadOptions' in sym, 'cleanup symbol')
            dest = drop
            edges, target, obj = elf.compare(folder, sym.removeprefix('.text.'), drop, 93)
            cleanup = bytearray(obj)
            require(len(edges) == 3, 'cleanup field count')
            for j, (symbol, typ, a) in edges.items():
                require((typ, a) == (9, -4), 'cleanup GOT')
                link(cleanup, drop, j, slots[symbol])
            require(cleanup == target, 'cleanup bytes')
            record['cleanup'] = dict(start=drop, placed_sha256=sha(cleanup))
        link(code, start, i, dest)
        record['bindings'].append(dict(offset=i, kind=kind, addend=add, symbol=batch.stable(sym),
                                       destination=dest))
    field = one(record['relocations'])['offset']
    require(code[:field]+code[field+4:] == native[:field]+native[field+4:], 'outside PC32')
    alternatives = {}
    for addr in strings:
        candidate = code.copy()
        link(candidate, start, field, addr)
        alternatives[addr] = candidate
    selected = one(a for a, b in alternatives.items() if b == native)
    record.update(diagnostic_va=selected, source_body_sha256=sha(code),
                  raw_equal_bytes=sum(x == y for x, y in zip(code, native)))
    for i in range(n):
        bad = alternatives[selected].copy()
        bad[i] ^= 1
        require(bad != native, 'mutation')
    print(hex(start), 'placed 15 fields, equal outside PC32', n-4,
          'diagnostic', hex(selected), 'other copy and all byte flips rejected')
    return record, bytes(code)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    b, c = base+'/bodies.bin', base+'/census.json'
    r = one(records)
    require(r['source_body_sha256'] == bodies_sha, 'payload')
    row = dict(id=WINDOW_PREFIX, target='node115', component='storage', dependency='vendored-crates',
               start=START, end=r['end'], evidence=c, target_body_sha256=r['target_body_sha256'],
               label='rocksdb 0.21.0 DBCommon::get_pinned with owned EVM key',
               source_kind='published-crate rebuild',
               boundary_basis='Complete #115 FDE, rustc 1.95.0 STT_FUNC, CFI and LSDA, 15 placed calls and one diagnostic PC32',
               source=dict(path=b, encoding='binary', offset=0, length=569, body_sha256=bodies_sha),
               relocations=dict(path=c, pointer=['records', 0, 'relocations']))
    return dict(windows=[row], evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/'research/byte-windows.json'
    shard = ROOT/'research/byte-windows/fp-storage.json'
    require(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())['shards'], 'shard')
    register(HERE)
    doc = json.loads(index.read_bytes())
    row = one(w for w in doc['windows'] if w['id'] == WINDOW_PREFIX)
    doc['windows'].remove(row)
    storage = json.loads(shard.read_bytes())
    storage['windows'].append(row)
    shard.write_text(json.dumps(storage, separators=(',', ':'), sort_keys=True)+'\n')
    index.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    registry = [w for w in prior.load_registry(ROOT)['windows'] if w['target'] == 'node115']
    windows = {w['start']: w for w in registry}
    for w in registry:
        if START < w['end'] and w['start'] < START+569:
            require(w['id'] == WINDOW_PREFIX, 'overlap '+w['id'])
    for a in CALLS:
        call = elf.read(a, 5)
        require(call[0] == 0xe8 and a+5+word(call, 1) == START, 'direct caller')
    dynamic, plt = addresses(elf.data, elf.secs)
    slots = destinations(windows, dynamic)
    strings = []
    result, blob = compare(args.build/'2', START, 0x3d59410, dynamic, slots, plt, strings)
    peer, _ = compare(args.build/'256', PEER, 0x29edc80, dynamic, slots, plt, strings)
    require(PEER in windows and 0x29edc80 in windows and 0x3d59410 in windows, 'existing records')
    require(result['diagnostic_va'] != peer['diagnostic_va'], 'data copies')
    result['source_offset'] = 0
    doc = dict(target_sha256=SHA, calls=CALLS, records=[result], peer=peer)
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print('PASS', sha(blob), 'registered scope 569 B, one PC32')
    if args.register:
        register_storage()
