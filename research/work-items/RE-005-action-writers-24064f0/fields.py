"""Compare the six field writers actually referenced by the 12-unit EVM payload."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-action-payload-links-24064f0'))
from links import ROWS, compare, digest, encode, original, require, rust

START = 0x240eef0


def extract(directory):
    functions = {}
    for path in sorted(directory.glob(rust.TRIPLE + '/release/deps/*.o')):
        raw = path.read_bytes()
        if not raw.startswith(b'\x7fELF') or b'15serialize_field' not in raw:
            continue
        for name, body, fields in rust.read_object(path)[0]:
            if rust.short(name) == ROWS[START]['symbol'] or '15serialize_field' in name:
                functions.setdefault(name, []).append((path.name, digest(raw), body, fields))
    caller, = [(file, name, fields) for name, cases in functions.items()
               for file, _, body, fields in cases if body == original(ROWS[START])
               and rust.short(name) == ROWS[START]['symbol']]
    file, name, fields = caller
    require([f for f, _ in fields] == ROWS[START]['relocations'], 'caller relocation mismatch')
    result = []
    for f, (kind, value) in fields:
        if kind != 'symbol' or '15serialize_field' not in value:
            continue
        require(f['kind'] == 4 and f['addend'] == -4, 'expected PLT32')
        (obj, sha, body, nested), = [hit for hit in functions[value] if hit[0] == file]
        result.append(dict(caller=name, offset=f['offset'], callee=value, object=obj,
                           object_sha256=sha, source=body.hex(), fields=nested))
    return result


def measure(rows):
    image = rust.Image(rust.NODE.read_bytes())
    summary = []
    require(len(rows) == 6 and len({r['offset'] for r in rows}) == 6, 'wrong field count')
    for row in rows:
        va = image.operand(START, row['offset'])
        require(0x1400000 <= va < 0x2624460, 'outside lane')
        source, target = bytes.fromhex(row['source']), image.body(va)
        fields = [f for f, _ in row['fields']]
        pair = dict(start=va, end=image.ends[va], target_sha256=digest(target),
                    source_length=len(source), target_length=len(target), offset=row['offset'])
        if len(source) == len(target):
            pair['comparison'] = compare(source, target, fields)
            require(pair['comparison']['relocation_qualified'], 'mismatch outside relocations')
            require(not compare(bytes([source[0] ^ 1]) + source[1:], target, fields)['relocation_qualified'],
                    'corruption survived')
            pair['destinations'] = [image.operand(va, f['offset']) for f in fields]
            for f, ref in row['fields']:
                require(rust.refers(image, va, f['offset'], ref) is not False, 'literal mismatch')
        summary.append(pair)
    return dict(target_sha256=rust.SHA, caller=START, objects=rows, results=summary)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    out = HERE / 'fields.json'
    result = measure(extract(args.objects) if args.objects else json.loads(out.read_bytes())['objects'])
    if args.write:
        require(args.objects, 'expected a build directory')
        out.write_bytes(encode(result))
    require(out.read_bytes() == encode(result), 'field records differ')
    print(rust.SHA, digest(out.read_bytes()))
    for row in result['results']:
        print(hex(row['start']), row['source_length'], row['target_length'],
              'relocation-qualified' if 'comparison' in row else 'extent mismatch')
