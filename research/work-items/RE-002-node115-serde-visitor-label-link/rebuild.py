"""Use a remote visit_bool's type description and an independent local visit_u8."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name('RE-002-node115-serde-visitor-got-link')
G = runpy.run_path(str(BASE / 'rebuild.py'))
P = G['P']
require, digest = P['require'], P['digest']


def assignments(possible, evidence, gap):
    by_name = defaultdict(list)
    for a, matches in sorted(possible.items()):
        if len(matches) == 1:
            by_name[next(iter(matches))].append(a)
    result = {}
    for name, group in by_name.items():
        runs = []
        for a in group:
            if not runs or a-runs[-1][-1] > gap:
                runs.append([])
            runs[-1].append(a)
        for run in runs:
            addresses = {bound for a in run for bound in possible[a][name]}
            if len(addresses) != len(run):
                continue
            pairs = list(zip(run, sorted(addresses)))
            if any(v not in possible[a][name] for a, v in pairs):
                continue
            for a, bound in pairs:
                u8 = min(possible[a][name][bound])
                path = min(evidence[a][name])
                result[a] = (bound, name, u8, path, run[0], len(run))
    return result


def replay(deps):
    data = (P['ROOT'] / P['PRIOR']['TARGET']).read_bytes()
    require(digest(data) == P['TARGET'], 'node #115')
    text, ro, relro, rel_map, _, ends = P['PRIOR']['load_node115_elf'](data)
    base = text['address']
    code = data[text['offset']:text['offset']+text['size']]
    sources, methods, ctors = P['load_methods'](deps)
    defaults = {r['start'] for r in json.loads((P['DEFAULTS'] / 'census.json').read_bytes())['records']}
    pending = G['outstanding'](methods)
    for row in json.loads((BASE / 'linked-comparison.json').read_bytes())['records']:
        pending.remove(row['start'])
    require(len(pending) == 4493, 'previous placements')
    targets = {a for a in pending if methods[a] == 'bytes'}
    local = sorted(a for a in pending if methods[a] == 'u8')

    def witness(a):
        require(a not in targets, 'measured witness')
        return code[a-base:ends[a]-base]

    slot, template = P['fixed_targets'](data, ro, rel_map, witness)
    for a, (body, fields) in ctors.items():
        require(P['compare'](body, witness(a), fields)['relocation_qualified'], 'constructor')
    anchors = {}

    def authenticate(a):
        if a not in anchors:
            require(methods[a] in ('u8', 'bool'), 'wrong helper')
            raw = witness(a)
            bound = tuple(a+o-add+struct.unpack_from('<i', raw, o)[0] for o, _, add in sources[a][1])
            table, got, display, message, ctor = bound
            require((got, message) == (slot, template) and ctor in ctors, 'fixed targets')
            require(witness(display) == bytes.fromhex('488b07488b4f08488b49184889c7ffe1'), 'display')
            info = P['PRIOR']['resolve_expected_vtable'](data, text, ro, relro, rel_map, ends, table)
            require(info and P['place'](sources[a], a, bound) == raw, 'Expected and source')
            anchors[a] = bound, info['expected']
        return anchors[a]

    got, = (s for s in P['PRIOR']['sections'](data) if s['name'] == '.got')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = dict(P['direct_edges'](code, base, ends, methods))
    evidence = defaultdict(lambda: defaultdict(list))
    for caller, visits in edges.items():
        jobs = targets.intersection(visits)
        if not jobs:
            continue
        for site, ptr, child in G['branches'](witness(caller), caller, decoder, got, rel_map):
            if child == caller or child not in edges:
                continue
            anchors_bool = [t for t in edges[child] if methods[t] == 'bool']
            if len(anchors_bool) != 1:
                continue
            b, = anchors_bool
            _, name = authenticate(b)
            for a in sorted(jobs):
                evidence[a][name].append((caller, visits[a], site, ptr, child, edges[child][b], b))

    possible = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    for a, labels in evidence.items():
        for b in local[bisect_left(local, a-G['LIMIT']):bisect_left(local, a+G['LIMIT'])]:
            bound, name = authenticate(b)
            if name in labels:
                possible[a][name][bound].append(b)
    plan = assignments(possible, evidence, 65536)
    short = assignments(possible, evidence, 4096)
    summary = Counter(pending=len(pending), byte_slice_methods=len(targets), local_u8=len(local),
                      candidates=len(possible), predictions=len(plan), short_predictions=len(short))
    short_failures = []
    for a, (bound, name, u8, _, _, _) in sorted(short.items()):
        predicted = P['place'](sources[a], a, bound)
        raw = code[a-base:ends[a]-base]
        if predicted != raw:
            short_failures.append(dict(address=a, u8=u8, expected=name, bindings=bound,
                                       prediction_sha256=digest(predicted), actual_sha256=digest(raw)))
    summary.update(short_failures=len(short_failures))
    records, rejected, linked = [], [], bytearray()
    for a, (bound, name, u8, path, first, size) in sorted(plan.items()):
        placed = P['place'](sources[a], a, bound)
        raw = code[a-base:ends[a]-base]
        require(len(raw) == len(placed), 'FDE length')
        caller, edge, site, ptr, child, child_site, b = path
        uid = ('node115-serde-core-vis-' if a in defaults else 'node115-serde-core-vis2-') + f'{a:x}'
        item = dict(id=uid, start=a, length=len(placed), label=name, bindings=bound,
                    caller=caller, visitor_site=edge, got_site=site, slot=ptr, child=child,
                    bool_site=child_site, bool_witness=b, u8_witness=u8,
                    run_first=first, run_size=size, unlinked_sha256=digest(sources[a][0]),
                    sha256=digest(placed))
        if placed != raw:
            rejected.append(dict(**item, raw_sha256=digest(raw),
                                 differences=[i for i, (x, y) in enumerate(zip(raw, placed)) if x != y]))
            continue
        for field in range(5):
            bad = list(bound)
            bad[field] += 8
            require(P['place'](sources[a], a, bad) != raw, 'shifted reference')
        records.append(dict(**item, offset=len(linked)))
        linked.extend(placed)
        summary.update(exact=1, exact_bytes=len(raw), controls=5,
                       unlinked_equal_bytes=sum(x == y for x, y in zip(sources[a][0], raw)))
    summary.update(rejected=len(rejected))
    print(dict(summary))
    doc = dict(target_sha256=P['TARGET'], linked_sha256=digest(linked), summary=dict(summary),
               records=records, rejected=rejected, short_failures=short_failures)
    return {'linked-code.bin': bytes(linked), 'linked-comparison.json': (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()}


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
