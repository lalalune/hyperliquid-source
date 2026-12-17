"""Reconstruct withheld Serde visitor anchors by signed vtable strides."""
import argparse
from collections import Counter
import csv
from functools import lru_cache
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
RUNS = runpy.run_path(str(HERE.with_name('RE-002-node115-serde-visitor-runs') / 'rebuild.py'))
BRANCH = runpy.run_path(str(HERE.with_name('RE-002-node115-serde-visitor-branch-link') / 'rebuild.py'))
P = RUNS['P']
require, digest = P['require'], P['digest']


def outstanding(methods):
    remaining = BRANCH['G']['outstanding'](methods)
    for name in ('got', 'label', 'branch'):
        packet = HERE.with_name('RE-002-node115-serde-visitor-' + name + '-link')
        for row in json.loads((packet / 'linked-comparison.json').read_bytes())['records']:
            remaining.remove(row['start'])
    require(len(remaining) == 3351, 'previous coverage')
    with (RUNS['BASE'] / 'predictions.tsv').open() as f:
        anchors = {int(row['anchor'], 16) for row in csv.DictReader(f, delimiter='\t')}
    require(len(anchors) == 4807, 'direct caller anchors')
    eligible = {a for a in remaining & anchors if methods[a] in ('bytes', 'bool')}
    require(len(eligible) == 1308, 'anchor cohort')
    return eligible


def partition(methods, ends):
    eligible = outstanding(methods)
    plans, held, ties = {}, set(), []
    for group in RUNS['runs'](methods, ends):
        positions = [i for i, a in enumerate(group) if a in eligible]
        if not positions:
            continue
        keep = positions[1::3] or positions[:1]
        held.update(group[i] for i in keep)
        for j in sorted(set(positions) - set(keep)):
            distance = min(abs(j-i) for i in keep)
            closest = [i for i in keep if abs(j-i) == distance]
            if len(closest) != 1:
                ties.append(group[j])
                continue
            i, = closest
            plans[group[j]] = group[i], j-i
    require(set(plans).isdisjoint(held) and set(plans) | held | set(ties) == eligible, 'partition')
    return plans, held, ties


def predictions(clean, text, ro, relro, relocs, ends, sources, ctors, plans, held):
    delta = text['offset'] - text['address']

    def witness(a):
        require(a not in plans, 'withheld body')
        return clean[a+delta:ends[a]+delta]

    slot, message = P['fixed_targets'](clean, ro, relocs, witness)
    for a, (body, fields) in ctors.items():
        require(P['compare'](body, witness(a), fields)['relocation_qualified'], 'constructor')

    @lru_cache(None)
    def valid(table):
        if not relro['address'] <= table <= relro['address'] + relro['size'] - 32:
            return False
        offset = table + relro['offset'] - relro['address']
        if struct.unpack_from('<QQQ', clean, offset) != (0, 0, 1):
            return False
        return bool(P['PRIOR']['resolve_expected_vtable'](
            clean, text, ro, relro, relocs, ends, table))

    @lru_cache(None)
    def authenticate(a):
        require(a in held, 'unexpected witness')
        raw = witness(a)
        bound = tuple(a+o-add+struct.unpack_from('<i', raw, o)[0] for o, _, add in sources[a][1])
        table, got, display, template, ctor = bound
        require(valid(table) and (got, template) == (slot, message), 'witness data')
        require(ctor in ctors and witness(display) == bytes.fromhex('488b07488b4f08488b49184889c7ffe1'),
                'witness calls')
        require(P['place'](sources[a], a, bound) == raw, 'witness source')
        return bound

    proposed, invalid = {}, []
    for a, (anchor, steps) in sorted(plans.items()):
        original = authenticate(anchor)
        addr = original[0] + 32*steps
        if not valid(addr):
            invalid.append(dict(start=a, anchor=anchor, steps=steps, table=addr))
            continue
        binding = (addr,) + original[1:]
        proposed[a] = binding, P['place'](sources[a], a, binding)
    return proposed, invalid


def replay(deps):
    image, text, ro, relro, relocs, ends = BRANCH['inputs']()
    sources, methods, ctors = P['load_methods'](deps)
    plans, held, ties = partition(methods, ends)
    delta = text['offset'] - text['address']
    clean = bytearray(image)
    for a in plans:
        require(ends[a]-a == len(sources[a][0]), 'complete FDE')
        clean[a+delta:ends[a]+delta] = bytes(ends[a]-a)
    proposals, invalid = predictions(bytes(clean), text, ro, relro, relocs, ends,
                                     sources, ctors, plans, held)
    defaults = {r['start'] for r in json.loads((P['DEFAULTS'] / 'census.json').read_bytes())['records']}
    stats = Counter(held=len(held), tied=len(ties), attempted=len(plans), invalid=len(invalid))
    records, failed, code, rejected = [], [], bytearray(), bytearray()
    for a, (bound, placed) in proposals.items():
        anchor, steps = plans[a]
        raw = image[a+delta:ends[a]+delta]
        prefix = 'node115-serde-core-vis-' if a in defaults else 'node115-serde-core-vis2-'
        row = dict(id=prefix+f'{a:x}', start=a, method=methods[a], length=len(raw), anchor=anchor,
                   steps=steps, bindings=bound, unlinked_sha256=digest(sources[a][0]), sha256=digest(placed))
        if raw != placed:
            diff = [i for i, (x, y) in enumerate(zip(placed, raw, strict=True)) if x != y]
            failed.append(dict(**row, offset=len(rejected), target_sha256=digest(raw), differing_offsets=diff))
            rejected.extend(placed)
            stats.update(rejected=1, rejected_bytes=len(raw), unequal_bytes=len(diff))
            continue
        for i in range(5):
            wrong = list(bound)
            wrong[i] += 8
            require(P['place'](sources[a], a, wrong) != raw, 'shifted operand')
        stats.update(exact=1, exact_bytes=len(raw), controls=5,
                     unlinked_equal_bytes=sum(x == y for x, y in zip(sources[a][0], raw, strict=True)))
        stats[methods[a]] += 1
        stats['defaults' if a in defaults else 'layouts'] += 1
        records.append(dict(**row, offset=len(code)))
        code.extend(placed)
    require(len(records)+len(failed)+len(invalid) == len(plans), 'complete outcomes')
    print(dict(stats))
    report = dict(target_sha256=P['TARGET'], linked_sha256=digest(code), rejected_sha256=digest(rejected),
                  summary=dict(stats), held=sorted(held), tied=ties, invalid=invalid, records=records,
                  rejected=failed)
    return {'linked-code.bin': bytes(code), 'rejected-code.bin': bytes(rejected),
            'linked-comparison.json': (json.dumps(report, indent=1)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    for name, data in replay(P['build'](args.build_dir) if args.build_dir else None).items():
        if args.output:
            (args.output / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name)
        print(digest(data), name)
