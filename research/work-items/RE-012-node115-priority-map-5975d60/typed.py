"""Cross-check the constructor and its callers' sort variants with the typed row."""
import argparse
import json
from pathlib import Path
import struct
import tempfile

import census as c
from census import require

DEST = {
    0x4dacc40: [0x64df4a0, 0x5157d00, 0x5809e50, 0x53f01f0, 0x64e8508, 0x64df4a0, 0x63f0a50],
    0x5157d00: [0x5ad6010, 0x64df480, 0x4cdca90, 0x64df4a0, 0x53f01f0,
                0x64df490, 0x64e5290, 0x64df4a0, 0x63f0a50],
    0x5809e50: [0x64df508, 0x64df508, 0x64df568, 0x64df588, 0x64df498,
                0x64df4a0, 0x57c0130, 0x63f0a50],
    0x53f01f0: [],
    0x4f36770: [0x64df498, 0x64df480, 0x4f5e640, 0x64df4a0, 0x64df498, 0x63f0a50, 0x64df4a0, 0x63f0a50],
    0x4f3c850: [0x64df498, 0x64df480, 0x4fa33b0, 0x64df4a0, 0x64df498, 0x63f0a50, 0x64df4a0, 0x63f0a50],
}


def extract(path):
    with tempfile.TemporaryDirectory(dir='work') as temp:
        for p in (path / 'target/release/deps').glob('*.o'):
            with p.open('rb') as stream:
                if stream.read(4) == b'\x7fELF':
                    (Path(temp) / p.name).symlink_to(p.resolve())
        objects = c.readers.Objects(Path(temp))
        functions = list(objects.functions())

    def select(prefix, part=''):
        m, = [m for m in functions if m['role'].startswith(prefix) and part in m['role']]
        return m

    root = select('from_unique_rows::<Key, usize>')
    tree = select('<BTreeMap<Key, usize> as FromIterator<(Key, usize)>>::from_iter')
    ring = select('<VecDeque<(Key, usize)>>::shrink_to')
    insert = select('insertion_sort_shift_left::<(Key, usize)', 'has_duplicate_keys')
    other = select('insertion_sort_shift_left::<(Key, usize)', 'FromIterator')
    require(insert['body'] == other['body'] and not other['fields'], 'insertion alias')
    return [root, tree, ring, insert,
            select('driftsort_main::<(Key, usize)', 'has_duplicate_keys'),
            select('driftsort_main::<(Key, usize)', 'FromIterator')]


def accept(code, start, m):
    return c.readers.maps.same(m, code) and all(
        f['addend'] == -4 and f['kind'] in (4, 9) and
        start + f['offset'] + 4 + struct.unpack_from('<i', code, f['offset'])[0] == expected
        for f, expected in zip(m['fields'], DEST[start], strict=True))


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--builds', nargs=2, type=Path)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = c.readers.Image()
    require(c.bp.digest(image.data) == c.readers.SHA, 'node #115')
    print(c.readers.SHA)
    path = c.HERE / 'typed.json'
    if args.builds:
        a, b = args.builds
        models = extract(a)
        require(a.resolve() != b.resolve() and models == extract(b), 'typed drift')
        print('Typed builds agree')
    else:
        require(not args.write, 'two builds required')
        models = json.loads(path.read_bytes())['models']
    for slot, target in [(0x64e8508, 0x4f36770), (0x64e5290, 0x4f3c850),
                         (0x64df4a0, 0x635de30), (0x64df480, 0x6355830),
                         (0x64df490, 0x141e251), (0x64df498, 0x141e264), (0x64df588, 0x635a7a0)]:
        require(image.relative[slot] == target, 'target slot')
    result = []
    for va, m in zip(DEST, models, strict=True):
        code = image.read(va, image.fdes[va] - va, '.text')
        body = bytes.fromhex(m['body'])
        require(accept(code, va, m) and c.readers.match(m, code, va, image) is not None, 'typed binding')
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            require(not accept(bad, va, m), 'flip')
        for bad in [code[:-1], code + b'\0']:
            require(not accept(bad, va, m), 'length')
        comp = c.bp.compare(body, code, m['fields'])
        print(hex(va), comp['raw_equal_bytes'], '/', len(body), 'raw,', len(m['fields']),
              'bindings, rejected', len(body), 'flips and two lengths')
        result.append(dict(start=va, end=image.fdes[va], target=c.bp.digest(code),
                           source=c.bp.digest(body), comparison=comp, operands=DEST[va]))
    require(result[0]['source'] == '407e11d375081810b153b889049f3e52ac507e1d4a9c937ffd2706f4ecb8803d',
            'registered constructor body')
    payload = json.dumps(dict(target_sha256=c.readers.SHA, models=models, records=result), indent=2) + '\n'
    if args.write:
        path.write_text(payload)
    require(payload == path.read_text(), 'typed export drift')


if __name__ == '__main__':
    main()
