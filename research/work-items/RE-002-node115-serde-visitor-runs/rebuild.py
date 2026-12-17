"""Replay Serde Visitor table runs from independent endpoint references."""
import argparse
import csv
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name('RE-002-node115-serde-visitor-link')
P = runpy.run_path(str(BASE / 'rebuild.py'))
require, digest = P['require'], P['digest']
NODE = P['ROOT'] / P['PRIOR']['TARGET']


def runs(methods, ends):
    groups = []
    for a in sorted(methods):
        if (not groups or methods[groups[-1][-1]] != methods[a] or
                (ends[groups[-1][-1]] + 15) & -16 != a):
            groups.append([])
        groups[-1].append(a)
    return groups


def replay(deps):
    data = NODE.read_bytes()
    require(digest(data) == P['TARGET'], 'node #115')
    text, ro, relro, rel_map, _, ends = P['PRIOR']['load_node115_elf'](data)
    methods_source, methods, ctors = P['load_methods'](deps)
    origin = text['offset'] - text['address']

    def native(a):
        return data[a+origin:ends[a]+origin]

    got, template = P['fixed_targets'](data, ro, rel_map, native)
    for a, (body, fields) in ctors.items():
        require(P['compare'](body, native(a), fields)['relocation_qualified'], 'constructor')

    def vtable(t):
        pos = relro['offset'] + t - relro['address']
        return (struct.unpack_from('<QQQ', data, pos) == (0, 0, 1) and
                P['PRIOR']['resolve_expected_vtable'](data, text, ro, relro, rel_map, ends, t))

    def endpoint(a):
        source, fields = methods_source[a]
        raw = native(a)
        bound = tuple(a+off-addend+struct.unpack_from('<i', raw, off)[0] for off, _, addend in fields)
        table, slot, thunk, message, ctor = bound
        require(vtable(table) and (slot, message) == (got, template), 'invalid endpoint')
        require(ctor in ctors and native(thunk) == bytes.fromhex('488b07488b4f08488b49184889c7ffe1'), 'callee')
        require(P['place']((source, fields), a, bound) == raw, 'endpoint source')
        return bound

    previous = BASE / 'predictions.tsv'
    with previous.open() as fh:
        records = list(csv.DictReader(fh, delimiter='\t'))
    # Never use a prior prediction to bind the endpoint that supplied its operands.
    eligible = {int(r['anchor'], 16) for r in records}
    considered = {int(r['start'], 16) for r in records}
    require(len(eligible) == 4807 and eligible.isdisjoint(considered), 'endpoint cohort')
    reserved = set()
    jobs = []
    for group in runs(methods, ends):
        sites = [i for i, a in enumerate(group) if a in eligible]
        if not sites:
            continue
        # Sample by method order, independently of the values in the link fields.
        keep = sorted(set(sites[::8] + sites[-1:]))
        reserved.update(group[i] for i in keep)
        jobs.extend((group, i, j) for i, j in zip(keep, keep[1:]) if i+1 < j)
    bindings = {a: endpoint(a) for a in sorted(reserved)}
    todo = {}
    for group, i, j in jobs:
        left, right = group[i], group[j]
        x, y = bindings[left], bindings[right]
        if x[1:] != y[1:] or y[0]-x[0] != 32*(j-i):
            continue
        for k in range(i+1, j):
            a = group[k]
            addr = x[0]+32*(k-i)
            if a in considered or not vtable(addr):
                continue
            require(a not in todo, 'duplicate prediction')
            todo[a] = (left, right, (addr,)+x[1:])
    require(set(todo).isdisjoint(reserved | considered), 'endpoint leakage')
    rows = ['start\tleft\tright\ttable\toffset\tlength\tunequal_bytes\tsha256']
    archive = bytearray()
    n = size = raw_equal = misses = 0
    for a, (left, right, bound) in sorted(todo.items()):
        source = methods_source[a]
        made = P['place'](source, a, bound)
        expected = native(a)
        diff = sum(b != c for b, c in zip(made, expected, strict=True))
        if not diff:
            for i in range(5):
                bad = list(bound)
                bad[i] += 32 if i == 0 else 8
                require(P['place'](source, a, bad) != expected, 'shifted field')
            n += 1
            size += len(made)
            raw_equal += sum(b == c for b, c in zip(source[0], expected, strict=True))
        else:
            off = source[1][0][0]
            require(made[:off] == expected[:off] and made[off+4:] == expected[off+4:], 'unexpected field')
            misses += diff
        rows.append(f'{a:#x}\t{left:#x}\t{right:#x}\t{bound[0]:#x}\t{len(archive)}\t{len(made)}\t{diff}\t{digest(made)}')
        archive.extend(made)
    summary = dict(target_sha256=P['TARGET'], previous_sha256=digest(previous.read_bytes()),
                   spacing=8, reserved=len(reserved), predictions=len(todo), matches=n, exact_bytes=size,
                   raw_equal_before=raw_equal, rejected=len(todo)-n, unequal_bytes=misses,
                   controls=n*5, archive_sha256=digest(archive))
    print(json.dumps(summary))
    return {'predictions.tsv': ('\n'.join(rows)+'\n').encode(), 'linked-code.bin': bytes(archive),
            'summary.json': (json.dumps(summary, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    for name, blob in replay(args.deps).items():
        if args.output:
            args.output.mkdir(parents=True, exist_ok=True)
            (args.output / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, 'replay '+name)
        print(digest(blob), name)
