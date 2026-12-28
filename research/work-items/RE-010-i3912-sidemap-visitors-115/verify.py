"""Match decoder bodies and follow Expected vtables to the compiled text."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-alt-action-deserializers'))
import rebuild as rb
import unwind_compare_115 as uw
from byte_progress import require

ARRAYS = (0x21d31e0, 0x3b2cf90)
STANDALONE = 0x1874120


def objects(base):
    functions, shared = {}, {}
    for path in sorted((base / rb.TRIPLE / 'release/deps').glob('*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        rows, data = rb.read_object(path)
        shared.update(data)
        for name, code, fields in rows:
            functions[name] = code, fields, path
    return functions, shared


def definition(base, name):
    for path in sorted((base / rb.TRIPLE / 'release/deps').glob('*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF' or name.encode() not in data:
            continue
        obj = uw.Object(data)
        for offset, _, section, start, size in obj.syms:
            if section and size and obj.text(offset) == name:
                yield obj, section, start


def extract(base, standalone):
    functions, shared = objects(base)

    def record(name):
        body, fields, _ = functions[name]
        refs = []
        for field, (kind, value) in fields:
            if kind == 'symbol' and field['kind'] == rb.PC32 and value in shared:
                kind, value = shared[value](field['addend'])
            refs.append([kind, rb.short(value) if kind == 'symbol' else value])
        return dict(symbol=rb.short(name), code=body.hex(), relocations=[f for f, _ in fields], refs=refs)

    owner, method, size, offsets = (('UnvalidatedTemplateRole', 'visit_seq', 220, [39, 97]) if standalone
                                    else ('SideMap', 'visit_newtype_struct', 463, [106, 365, 417]))
    name, = [n for n, (b, _, _) in functions.items() if owner in n and method in n and len(b) == size]
    obj = uw.Object(functions[name][2].read_bytes())
    _, section, offset, length = next(row for row in obj.functions() if name in row[0])
    require(length == size, 'symbol length')
    descriptors = {}
    for at in offsets:
        kind, symbol, addend = obj.relocations(section)[offset + at]
        require((kind, addend) == (rb.PC32, -4), 'vtable reference')
        sec, start = obj.place((kind, symbol, addend + 4))
        source = obj
        if not sec:
            (source, sec, start), = definition(base, obj.symbol(symbol))
        require(sec and start == 0 and len(source.section(sec)) == 32, 'vtable extent')
        table = source.relocations(sec)
        require(set(table) == {24}, 'method position')
        kind, symbol, addend = table[24]
        require((kind, addend) == (rb.ABS64, 0), 'method address')
        target = source.symbol(symbol)
        require('Expected$GT$3fmt' in target, 'method symbol')
        descriptors[str(at)] = dict(raw=source.section(sec).hex(), method=record(target))
    return dict(reader=record(name), tables=descriptors)


def compare_code(image, address, record):
    body = bytes.fromhex(record['code'])
    require(image.ends.get(address) == address + len(body), f'{address:#x} extent')
    fields = record['relocations']
    actual = image.body(address)
    require(rb.compare(body, actual, fields)['relocation_qualified'], f'{address:#x} code')
    references = 0
    for field, ref in zip(fields, record['refs'], strict=True):
        result = rb.refers(image, address, field['offset'], ref)
        require(result is not False, f'{address:#x} operand {field["offset"]}')
        references += bool(result)
    return (len(body), sum(a == b for a, b in zip(body, actual)), len(fields), references)


def check(image, address, sample):
    code = {address: compare_code(image, address, sample['reader'])}
    offsets = {39, 97} if address == STANDALONE else {106, 365, 417}
    tables = sample['tables']
    require(set(map(int, tables)) == offsets, 'table set')
    if address != STANDALONE:
        require(tables['106'] == tables['365'], 'repeated table')
    bindings = {}
    for at, table in tables.items():
        pos = image.operand(address, int(at))
        require(image.at(pos, 32) == bytes.fromhex(table['raw']), f'{pos:#x} data')
        require([i for i in range(32) if pos+i in image.pointers] == [24], 'vtable relocation')
        target = image.pointers[pos + 24]
        code[target] = compare_code(image, target, table['method'])
        bindings[int(at)] = (pos, target)
    return code, bindings


def verify(image, cases):
    require(cases['target'] == rb.SHA, 'target')
    all_code, data = {}, set()
    for address in (STANDALONE, *ARRAYS):
        suffix = '-direct' if address == STANDALONE else ''
        positive = cases['array' + suffix]
        original = cases['original' + suffix]
        require(positive['reader']['code'] == original['reader']['code'], 'reader bytes differ')
        require(positive['reader']['relocations'] == original['reader']['relocations'], 'reader fields differ')
        code, bindings = check(image, address, positive)
        all_code.update(code)
        data.update(table for table, _ in bindings.values())
        print(f'{address:#x}', code[address], '(bytes, raw, fields, checked literals)')
        for at, (vtable, method) in sorted(bindings.items()):
            print(f'  +{at} -> {vtable:#x} -> {method:#x}', code[method])
        at = 97 if address == STANDALONE else 106
        reject(image, address, original, f'{bindings[at][1]:#x} code')
    print('unique code', len(all_code), 'totals', tuple(map(sum, zip(*all_code.values()))))
    print('unique vtables', len(data), 'original model rejected for all three readers')


def reject(image, address, sample, reason):
    try:
        check(image, address, sample)
    except ValueError as exc:
        if str(exc) == reason:
            return
        raise
    raise ValueError(f'accepted {reason}')


def controls(image, cases):
    for address in (STANDALONE, *ARRAYS):
        sample = cases['array-direct' if address == STANDALONE else 'array']
        at = 97 if address == STANDALONE else 106
        pos = image.operand(address, at)
        method = image.pointers[pos + 24]
        for which, key, failure in [('reader', 'code', f'{address:#x} code'),
                                    ('table', 'raw', f'{pos:#x} data'),
                                    ('method', 'code', f'{method:#x} code')]:
            bad = deepcopy(sample)
            item = {'reader': bad['reader'], 'table': bad['tables'][str(at)],
                    'method': bad['tables'][str(at)]['method']}[which]
            raw = bytearray.fromhex(item[key])
            raw[0] ^= 1
            item[key] = raw.hex()
            if address in ARRAYS:
                bad['tables']['365'] = bad['tables']['106']
            reject(image, address, bad, failure)
        bad = deepcopy(sample)
        text, = bad['tables'][str(at)]['method']['refs']
        require(text[0] == 'bytes', 'formatter literal')
        text[1] = '00' + text[1][2:]
        if address in ARRAYS:
            bad['tables']['365'] = bad['tables']['106']
        reject(image, address, bad, f'{method:#x} operand 14')
    print('12 corruptions rejected')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    path = HERE / 'records.json'
    if args.build:
        cases = {'target': rb.SHA}
        for variant in ('original', 'array'):
            for suffix in ('', '-direct'):
                key = variant + suffix
                cases[key] = extract(args.build / key, bool(suffix))
    else:
        require(not args.write, 'need --build to write')
        cases = json.loads(path.read_bytes())
    image = rb.Image(rb.NODE.read_bytes())
    print('Linux x86-64 node #115', rb.SHA)
    verify(image, cases)
    if args.controls:
        controls(image, cases)
    if args.write:
        path.write_text(json.dumps(cases, indent=2) + '\n', encoding="utf-8")
    else:
        require(cases == json.loads(path.read_bytes()), 'different rebuild')
