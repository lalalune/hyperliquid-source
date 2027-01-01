# SPDX-License-Identifier: MIT
"""Compare compiler output for both writers and four copies. The target is read as data."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
EARLIER = HERE.parent / 'RE-002-node115-deps-pc-serialize'
PREVIOUS = 'research/byte-windows/deps-pc-serialize.json'
REL = HERE.relative_to(ROOT).as_posix()
reader = runpy.run_path(str(EARLIER / 'census.py'))
require = reader['require']
import unwind_compare_115 as unwind  # noqa: E402


def fields(frame):
    return {name: value.hex() if isinstance(value, bytes) else value
            for name, value in frame.items() if name in unwind.FIELDS}


def records_from_objects(build, blob, doc):
    """Use the object symbol and bytes, never a match on length alone."""
    found = {}
    by_symbol = {r['symbol']: r for r in doc['records']}
    for path in sorted((build / 'u16/release/deps').glob('pc-*.o')):
        data = path.read_bytes()
        if reader['SYMBOL'].encode() not in data:
            continue
        obj = unwind.Object(data)
        for names, section, offset, size in obj.functions():
            for name in set(names) & by_symbol.keys():
                r = by_symbol[name]
                start, off = r['start'], r['source_offset']
                body, relocations = obj.body(section, offset, size)
                require(size == r['end'] - start and body == blob[off:off + size], 'object body')
                require(sorted(relocations) == sorted((x['offset'], x['width']) for x in r['relocations']),
                        'independent relocation layout')
                frame = obj.frame(section, offset)
                require(start not in found and frame is not None, 'one compiler frame')
                found[start] = frame
    require(len(found) == 2, 'both compiler frames')
    target = unwind.load_target()
    rows = []
    for r in doc['records'] + doc['copies']:
        start = r['start']
        source = found[r.get('primary', start)]
        native = target.frame(start)
        why = unwind.cause(source, native)
        diff = unwind.differences(source, native)
        rows.append(dict(start=start, verdict=why, differences=diff,
                         compiled=fields(source), target=fields(native)))
        print('unwind', hex(start), why, 'difference count', len(diff))
    return rows


def check_unwind(doc, records):
    target = unwind.load_target()
    rows = doc['records'] + doc['copies']
    require(len(records) == len(rows) == 6, 'unwind row count')
    for r, frame in zip(rows, records):
        a = r['start']
        expected = fields(target.frame(a))
        require(frame['start'] == a and frame['verdict'] == 'equal' and not frame['differences'],
                'unwind verdict')
        require(frame['compiled'] == frame['target'] == expected, 'unwind record content')
        require(expected['range'] == r['end'] - a and expected['lsda'] is None, 'range and LSDA')
    print('unwind records equal', len(rows), 'exception tables present', 0)


def evidence(blob, doc):
    target_data, shift, _ = reader['image']()
    original = json.loads((EARLIER / 'census.json').read_bytes())
    before = original['records'] + original['copies']
    rows = doc['records'] + doc['copies']
    reader['verify'](doc, blob)
    check_symbols(doc)
    require(len(rows) == len(before) == 6, 'six comparisons')
    raw = masked = size = 0
    for old, r in zip(before, rows):
        a, b, off = r['start'], r['end'], r['source_offset']
        require(all(old[k] == r[k] for k in ('start', 'end', 'target_body_sha256', 'relocations')),
                'same boundaries, target digest and masks')
        require(len(old['non_relocation_difference_offsets']) == 8, 'historical negative result')
        require(r['relocation_qualified'] and r['non_relocation_difference_offsets'] == [],
                'unmasked mismatch')
        body = blob[off:off + b - a]
        target = target_data[a + shift:b + shift]
        for pos in old['non_relocation_difference_offsets']:
            bad = bytearray(body)
            bad[pos] ^= 1
            result = reader['compare'](bytes(bad), target, r['relocations'])
            require(not result['relocation_qualified'] and result['non_relocation_difference_offsets'] == [pos],
                    'corrupted fixed byte must fail at its own offset')
        short = reader['compare'](body, target, r['relocations'][1:])
        require(not short['relocation_qualified'], 'omitted operand must expose an actual difference')
        n = 4 * len(r['relocations'])
        print(hex(a), 'length', b-a, 'raw', r['raw_equal_bytes'], 'fixed', b-a-n,
              'operands', n//4, 'controls', 9)
        raw += r['raw_equal_bytes']
        masked += n
        size += b-a
    print('total', size, 'raw', raw, 'fixed', size-masked, 'field bytes', masked,
          'mismatches', 0, 'controls rejected', 54)


def windows(doc):
    rows = reader['windows'](doc)
    prior = json.loads((ROOT / PREVIOUS).read_bytes())['windows']
    for w, old in zip(rows, prior):
        require(all(w[k] == old[k] for k in ('id', 'start', 'end', 'component', 'target', 'target_body_sha256')),
                'window identity')
        w['source']['path'] = REL + '/bodies.bin'
        w['evidence'] = w['relocations']['path'] = REL + '/census.json'
        w['label'] = w['label'].split('; partial')[0] + ' (qualified after writer inlining)'
        w['source_kind'] = ('Rust 1.95.0 ThinLTO with 16 codegen units, derived Pc stand-in, '
                            'rmp-serde 1.3.0 with one inline attribute on serialize_u64. '
                            'The two compiled writers also supply the four same-shape comparisons.')
    return dict(schema_version=1, windows=rows)


def encoded(doc):
    return (json.dumps(doc, indent=1, sort_keys=True) + '\n').encode()


def check_symbols(doc):
    names = [r['symbol'] for r in doc['records']]
    pattern = re.escape(reader['SYMBOL']) + r'17h[0-9a-f]{16}E'
    require(len(set(names)) == len(names) == 2 and all(re.fullmatch(pattern, n) for n in names),
            'two distinct Rust writer symbols')


def check_census(data):
    # Object lookup above used the full symbols. Only their Rust-generated
    # disambiguators may vary across clean builds in different worktrees.
    saved = (HERE / 'census.json').read_bytes()
    original, rebuilt = json.loads(saved), json.loads(data)
    check_symbols(original)
    check_symbols(rebuilt)
    for old, new in zip(original['records'], rebuilt['records']):
        print('rebuilt', hex(new['start']), new['symbol'])
        new['symbol'] = old['symbol']
    require(encoded(rebuilt) == saved, 'different writer census')


def main(args):
    if not args:
        blob = (HERE / 'bodies.bin').read_bytes()
        doc = json.loads((HERE / 'census.json').read_bytes())
        evidence(blob, doc)
        check_unwind(doc, json.loads((HERE / 'unwind.json').read_bytes()))
        require(encoded(windows(doc)) == (HERE / 'windows.json').read_bytes(), 'candidate windows')
        return
    require(len(args) == 2 and args[0] in ('--control', '--write', '--rebuild'), 'mode and build directory')
    mode, build = args[0], Path(args[1])
    blob, doc = reader['select'](build)
    if mode == '--control':
        res = reader['verify'](doc, blob)
        require(len(res) == 6 and all(n == 6 for _, _, _, n in res), 'unmodified rmp-serde control')
        print('unmodified rmp-serde', res)
        return
    evidence(blob, doc)
    records = records_from_objects(build, blob, doc)
    check_unwind(doc, records)
    outputs = {'bodies.bin': blob, 'census.json': encoded(doc), 'unwind.json': encoded(records),
               'windows.json': encoded(windows(doc))}
    for name, data in sorted(outputs.items()):
        if mode == '--write':
            (HERE / name).write_bytes(data)
        elif name == 'census.json':
            check_census(data)
        else:
            require((HERE / name).read_bytes() == data, 'different rebuild of ' + name)
        print(name, hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main(sys.argv[1:])
