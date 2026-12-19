"""Check alternate MessagePack and serde switch placements in #115."""
import argparse
from collections import defaultdict
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "readers", HERE.with_name("RE-001-node115-map-switch-rodata") / "replay.py")
readers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readers)
tables = readers.tables
require = tables.require


def original_body(entry, row, obj, sec, node):
    """Reverse earlier code placements only in independently emitted operand slots."""
    f = int(row['consumer'], 16)
    src = entry['source']
    off = src.get('offset', 0)
    body = obj.body(sec)
    n = len(body)
    raw = (tables.ROOT / src['path']).read_bytes()[off:off+n]
    require(entry['end'] == f+n and row['length'] == n and src.get('length', n) == n
            and src['encoding'] == 'binary' and tables.digest(raw) == src['body_sha256']
            and row['input_sha256'] == tables.digest(body), 'registry ' + hex(f))
    unlinked = bytearray(raw)
    fields = 0
    for pos, kind, _, _ in obj.rela(sec):
        require(kind in (2, 4, 9, 41, 42) and body[pos:pos+4] == bytes(4), 'code operand')
        if raw[pos:pos+4] != bytes(4):
            require(raw[pos:pos+4] == node.read(f+pos, 4), 'unexpected placement')
            fields += 1
            unlinked[pos:pos+4] = bytes(4)
    require(unlinked == body, 'unlinked ' + hex(f))
    return fields


def check_sources(results, out):
    registry = tables.bp.load_registry(tables.ROOT, 'research/byte-windows.json')
    code = {r['start']: r for r in registry['windows'] if r['target'] == 'node115'}
    node = tables.scan.Node()
    pending = defaultdict(list)
    for row, _ in results.values():
        pending[row['build'], row['symbol'], row['input_sha256']].append(row)
    placed = fields = 0
    for k in tables.BUILDS:
        folder = out / k / 'x86_64-unknown-linux-gnu/release/deps'
        names = {name for build, name, _ in pending if build == k}
        for obj in tables.objects.load(sorted(folder.glob('*.rcgu.o.rcgu.o'))):
            for _, (name, _, _, sec, value, n) in obj.funcs:
                if name not in names or value or n != obj.secs[sec][4]:
                    continue
                key = k, name, tables.digest(obj.body(sec))
                for row in pending.pop(key, []):
                    entry = code[int(row['consumer'], 16)]
                    count = original_body(entry, row, obj, sec, node)
                    placed += count > 0
                    fields += count
    require(not pending, 'missing symbol')
    print(len(results)-placed, 'direct compiler hashes,', placed, 'after undoing', fields, 'placed fields')


def offsets(row, data):
    starts = sorted({b for _, b, _ in row['refs']})
    shift = int(row['va'], 16) - int(row['consumer'], 16)
    return starts, [max(b for b in starts if b <= 4*i) + shift + x
                    for i, (x,) in enumerate(struct.iter_unpack('<i', data))]


def compare_layouts(results):
    groups = defaultdict(list)
    for a, (row, data) in sorted(results.items()):
        if len(data) == 972:
            groups[row['input_sha256']].append(a)
    require(len(groups) == 4 and all(len(v) == 3 for v in groups.values()), 'reader groups')
    first = None
    for index, group in enumerate(groups.values()):
        row, data = results[group[0]]
        starts, local = offsets(row, data)
        require(starts == [0, 900], 'two bases')
        if first is None:
            first = local
        diff = sum(x != y for x, y in zip(first, local, strict=True))
        require(bool(diff) == (index != 0), 'distinct reader')
        print(*(hex(a) for a in group), row['length'], 'code bytes,', len(set(local)),
              'destinations,', diff, 'of 243 differ from first layout')
    for a in [0x58f2b4, 0x45fad0, 0x5e0f98]:
        row, data = results[a]
        starts, local = offsets(row, data)
        print(hex(a), 'base offsets', starts, 'local destinations', len(set(local)),
              'first and last', local[0], local[-1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out', type=Path)
    parser.add_argument('--discover', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    tables.BUILDS = ['vt', 'alerts', 'pack4', 'all8', 'all64']
    tables.SOURCE = (HERE / 'linked.bin').relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / 'records.json').relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    check_sources(results, args.out)
    readers.check_siblings(results)
    compare_layouts(results)
    tables.register(results, args.register, family='reader-variant')
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == '__main__':
    main()
