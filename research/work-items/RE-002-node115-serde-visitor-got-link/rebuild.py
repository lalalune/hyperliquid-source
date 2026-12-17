"""Predict default visitor relocations across an indirect numeric dispatch."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name('RE-002-node115-serde-visitor-link')
P = runpy.run_path(str(BASE / 'rebuild.py'))
require, digest = P['require'], P['digest']
LIMIT = 1 << 20


def outstanding(methods):
    pending = set(methods)
    for packet in (BASE, HERE.with_name('RE-002-node115-serde-visitor-runs')):
        with (packet / 'predictions.tsv').open() as fh:
            for r in csv.DictReader(fh, delimiter='\t'):
                if not int(r['unequal_bytes']):
                    pending.remove(int(r['start'], 16))
    peer = HERE.with_name('RE-002-node115-serde-visitor-peer-link')
    for r in json.loads((peer / 'linked-comparison.json').read_bytes())['records']:
        pending.remove(r['start'])
    require(len(pending) == 5665, 'prior assignments')
    return pending


def branches(raw, start, decoder, got, relocations):
    lo, hi = got['address'], got['address'] + got['size']
    for site, size, mnemonic, _ in decoder.disasm_lite(raw, start):
        off = site - start
        if size != 6 or mnemonic not in ('call', 'jmp'):
            continue
        if raw[off:off+2] not in (b'\xff\x15', b'\xff\x25'):
            continue
        slot = site + 6 + struct.unpack_from('<i', raw, off+2)[0]
        if lo <= slot <= hi - 8 and slot % 8 == 0 and slot in relocations:
            yield site, slot, relocations[slot]


def plan(data, code, base, ends, methods, pending, relocs):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    got, = (s for s in P['PRIOR']['sections'](data) if s['name'] == '.got')
    edges = dict(P['direct_edges'](code, base, ends, methods))
    proposals = defaultdict(list)
    for caller, visits in edges.items():
        candidates = [t for t in visits if t in pending and methods[t] != 'bool']
        if not candidates:
            continue
        raw = code[caller-base:ends[caller]-base]
        for site, slot, child in branches(raw, caller, decoder, got, relocs):
            if child == caller or child not in edges:
                continue
            nested = edges[child]
            anchors = [t for t in nested if methods[t] == 'bool']
            if len(anchors) != 1:
                continue
            anchor, = anchors
            for target in candidates:
                # Locality separates copies in distinct compilation units.
                if abs(anchor-target) >= LIMIT:
                    continue
                edge = visits[target]
                # Inlined dispatches can contain several numeric arms.
                # Use the first for byte slices and the nearest preceding arm
                # (then a following arm) for the remaining visitor methods.
                rank = site if methods[target] == 'bytes' else (edge < site, edge-site)
                proposals[target].append((rank, caller, site, slot, child, anchor, nested[anchor], edge))
    selected = {a: min(v)[1:] for a, v in proposals.items()}
    require(set(selected).isdisjoint(x[4] for x in selected.values()), 'overlapping roles')
    return selected, {a: len(v) for a, v in proposals.items()}


def replay(deps):
    data = (P['ROOT'] / P['PRIOR']['TARGET']).read_bytes()
    require(digest(data) == P['TARGET'], 'node #115')
    text, ro, relro, relocs, _, ends = P['PRIOR']['load_node115_elf'](data)
    base = text['address']
    code = data[text['offset']:text['offset']+text['size']]
    sources, methods, ctors = P['load_methods'](deps)
    defaults = {r['start'] for r in json.loads((P['DEFAULTS'] / 'census.json').read_bytes())['records']}
    pending = outstanding(methods)
    predictions, counts = plan(data, code, base, ends, methods, pending, relocs)

    def witness(a):
        require(a not in predictions, 'measured witness')
        return code[a-base:ends[a]-base]

    slot, template = P['fixed_targets'](data, ro, relocs, witness)
    for a, (body, fields) in ctors.items():
        require(P['compare'](body, witness(a), fields)['relocation_qualified'], 'constructor')
    anchors = {}
    for a in sorted({choice[4] for choice in predictions.values()}):
        require(methods[a] == 'bool', 'witness method')
        raw = witness(a)
        bound = tuple(a+o-add+struct.unpack_from('<i', raw, o)[0] for o, _, add in sources[a][1])
        table, got, display, message, ctor = bound
        require((got, message) == (slot, template) and ctor in ctors, 'fixed targets')
        require(witness(display) == bytes.fromhex('488b07488b4f08488b49184889c7ffe1'), 'display')
        require(P['PRIOR']['resolve_expected_vtable'](data, text, ro, relro, relocs, ends, table),
                'Expected vtable')
        require(P['place'](sources[a], a, bound) == raw, 'source of anchor')
        anchors[a] = bound

    summary = Counter(pending=len(pending), predictions=len(predictions), bool_anchors=len(anchors))
    records, rejected, linked = [], [], bytearray()
    for a, (caller, site, got, child, anchor, bool_edge, edge) in sorted(predictions.items()):
        bound = anchors[anchor]
        placed = P['place'](sources[a], a, bound)
        raw = code[a-base:ends[a]-base]
        require(len(raw) == len(placed), 'FDE length')
        differences = [i for i, (x, y) in enumerate(zip(placed, raw)) if x != y]
        uid = ('node115-serde-core-vis-' if a in defaults else 'node115-serde-core-vis2-') + f'{a:x}'
        item = dict(id=uid, start=a, length=len(raw), method=methods[a], caller=caller,
                    target_edge=edge, got_edge=site, slot=got, child=child, bool_edge=bool_edge,
                    anchor=anchor, bindings=bound, candidates=counts[a],
                    unlinked_sha256=digest(sources[a][0]), sha256=digest(placed))
        if differences:
            rejected.append(dict(**item, target_sha256=digest(raw), differing_offsets=differences))
            summary.update(rejected=1, rejected_bytes=len(raw), unequal_bytes=len(differences))
            continue
        for field in range(5):
            bad = list(bound)
            bad[field] += 8
            require(P['place'](sources[a], a, bad) != raw, 'wrong placement')
        records.append(dict(**item, offset=len(linked)))
        linked.extend(placed)
        summary.update(exact=1, exact_bytes=len(raw), controls=5,
                       unlinked_equal_bytes=sum(a == b for a, b in zip(sources[a][0], raw)))
    print(dict(summary))
    doc = dict(target_sha256=P['TARGET'], linked_sha256=digest(linked), summary=dict(summary),
               records=records, rejected=rejected)
    return {'linked-code.bin': bytes(linked), 'linked-comparison.json': (json.dumps(doc, indent=1)+'\n').encode()}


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
