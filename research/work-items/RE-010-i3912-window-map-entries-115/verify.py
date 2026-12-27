"""Follow both Window writers through every direct call in the same build."""
import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-alt-action-serializers'))
import rebuild as rb
from byte_progress import require

ROOTS = (0x28e6ed0, 0x53af860)
ENTRIES = ((0x259bc50, 0x258e550), (0x50877d0, 0x508ba60))
KEYS = {91: '6e', 130: '6d'}


def objects(directory):
    functions, shared = {}, {}
    for path in sorted(directory.glob('alt_action_harness-*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        rows, literals = rb.read_object(path)
        for name, body, fields in rows:
            functions[name] = (body, fields)
        shared.update(literals)
    root, = [name for name, (body, _) in functions.items()
             if 'vote_global..Window$GT$9serialize' in name and len(body) == 573]

    # Walk by the complete object symbol. Canonicalize only after resolving
    # each edge, keeping distinct monomorphizations even for identical bytes.
    names = [root]
    result = []
    for name in names:
        body, fields = functions[name]
        refs = []
        for field, (kind, value) in fields:
            if field['kind'] == rb.PLT32:
                require(kind == 'symbol' and value in functions, 'missing direct callee')
                if value not in names:
                    names.append(value)
                kind, value = 'local', names.index(value)
            elif field['kind'] == rb.PC32 and kind == 'symbol':
                kind, value = shared.get(value, (kind, value))
            if kind == 'symbol':
                value = rb.short(value)
            refs.append([kind, value])
        result.append(dict(symbol=rb.short(name), body=body.hex(),
                           relocations=[f for f, _ in fields], refs=refs))
    return result


def check(image, rows, root):
    queue = [(root, 0)]
    seen = {}
    counts = Counter()
    for start, index in queue:
        if start in seen:
            require(seen[start] == index, 'conflicting callee')
            continue
        seen[start] = index
        row = rows[index]
        body = bytes.fromhex(row['body'])
        fields = row['relocations']
        require(image.ends.get(start) == start + len(body), f'{start:#x} extent')
        expected = image.body(start)
        result = rb.compare(body, expected, fields)
        require(result['relocation_qualified'], f'{start:#x} code')
        counts.update(functions=1, size=len(body), fields=len(fields),
                      raw=sum(x == y for x, y in zip(body, expected)))
        for f, (kind, value) in zip(fields, row['refs'], strict=True):
            offset = f['offset']
            if f['kind'] == rb.PLT32:
                require(kind == 'local' and 0 <= value < len(rows), 'callee index')
                queue.append((image.operand(start, offset), value))
                counts['calls'] += 1
            elif kind in ('bytes', 'table'):
                require(rb.refers(image, start, offset, (kind, value)), f'{start:#x}+{offset} literal')
                counts['literals'] += 1
            else:
                require(kind in ('symbol', 'data'), 'unknown referent')
                counts[kind] += 1
    require(set(seen.values()) == set(range(len(rows))), 'disconnected object')
    return seen, counts


def root_fields(rows):
    return {f['offset']: w for f, w in zip(rows[0]['relocations'], rows[0]['refs'], strict=True)}


def verify(image, cases):
    require(cases['target'] == rb.SHA, 'target')
    rows = cases['usize']
    positive = root_fields(rows)
    for variant, keys in [('plain', KEYS), ('usize', KEYS), ('renamed', {91: '61', 130: '6f'})]:
        case = cases[variant]
        require(case[0]['body'] == rows[0]['body'], 'writer body changed')
        require(case[0]['relocations'] == rows[0]['relocations'], 'writer fields changed')
        fields = root_fields(case)
        for offset, value in keys.items():
            require(fields[offset] == ['bytes', value], f'{variant} key at {offset}')
        for offset in (104, 146):
            kind, index = fields[offset]
            require(kind == 'local' and 'serialize_entry' in case[index]['symbol'], 'entry')
            size = 252 if variant == 'plain' and offset == 104 else 258
            require(len(bytes.fromhex(case[index]['body'])) == size, 'entry size')
    total = Counter()
    for root, entries in zip(ROOTS, ENTRIES):
        seen, counts = check(image, rows, root)
        require(len(seen) == 8, 'direct closure')
        for offset, target in zip((104, 146), entries):
            require(image.operand(root, offset) == target and seen[target] == positive[offset][1], 'entry call')
        print(f'{root:#x} n -> {entries[0]:#x}, m -> {entries[1]:#x}')
        print(' '.join(f'{address:#x}={index}' for address, index in seen.items()))
        total.update(counts)
        for variant, failure in [('plain', f'{entries[0]:#x} extent'), ('renamed', f'{root:#x}+91 literal')]:
            reject(image, cases[variant], root, failure)
        require(not rb.refers(image, root, 130, root_fields(cases['renamed'])[130]), 'renamed m')
    print(dict(total))
    print('plain n 252 vs 258 and renamed a/o rejected in both copies')


def reject(image, rows, root, failure):
    try:
        check(image, rows, root)
    except ValueError as exc:
        if str(exc) == failure:
            return
        raise
    raise ValueError(f'accepted {failure}')


def controls(image, original):
    for root in ROOTS:
        rows = deepcopy(original)
        body = bytearray.fromhex(rows[0]['body'])
        body[0] ^= 1
        rows[0]['body'] = body.hex()
        reject(image, rows, root, f'{root:#x} code')
        rows = deepcopy(original)
        root_fields(rows)[130][1] = '6f'
        reject(image, rows, root, f'{root:#x}+130 literal')
        rows = deepcopy(original)
        root_fields(rows)[104][1] = 0
        reject(image, rows, root, f'{image.operand(root, 104):#x} extent')
    print('6 corruptions rejected')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    path = HERE / 'objects.json'
    if args.build:
        cases = {case: objects(args.build / case) for case in ('plain', 'usize', 'renamed')}
        cases['target'] = rb.SHA
    else:
        require(not args.write, 'supply --build to export')
        cases = json.loads(path.read_bytes())
    image = rb.Image(rb.NODE.read_bytes())
    print('Linux x86-64 node #115', rb.SHA)
    verify(image, cases)
    if args.controls:
        controls(image, cases['usize'])
    if args.write:
        path.write_text(json.dumps(cases, indent=2) + '\n')
    else:
        require(cases == json.loads(path.read_bytes()), 'object replay differs')
