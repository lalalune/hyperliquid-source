"""Predict Serde default method relocations from a separate helper in the same dispatch."""
import argparse
from collections import Counter, defaultdict
import csv
import functools
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name('RE-002-node115-serde-visitor-link')
P = runpy.run_path(str(BASE / 'rebuild.py'))
require, digest = P['require'], P['digest']
DISPLAY = bytes.fromhex('488b07488b4f08488b49184889c7ffe1')


def previous_matches():
    for packet in (BASE, HERE.with_name('RE-002-node115-serde-visitor-runs')):
        with (packet / 'predictions.tsv').open() as source:
            for row in csv.DictReader(source, delimiter='\t'):
                if not int(row['unequal_bytes']):
                    yield int(row['start'], 16)


def decode(raw, start, decoder):
    """Direct CALL or JMP and a RIP-relative LEA, on decoded boundaries only."""
    for va, size, mnemonic, _ in decoder.disasm_lite(raw, start):
        i = va - start
        if size == 5 and mnemonic in ('call', 'jmp') and raw[i] in (0xe8, 0xe9):
            yield 'branch', va, va + 5 + struct.unpack_from('<i', raw, i+1)[0]
        if (size == 7 and mnemonic == 'lea' and 0x48 <= raw[i] <= 0x4f and
                raw[i+1] == 0x8d and raw[i+2] & 0xc7 == 5):
            yield 'lea', va, va + 7 + struct.unpack_from('<i', raw, i+3)[0]


def replay(deps):
    data = (P['ROOT'] / P['PRIOR']['TARGET']).read_bytes()
    require(digest(data) == P['TARGET'], 'node #115')
    text, ro, relro, rel_map, _, ends = P['PRIOR']['load_node115_elf'](data)
    base = text['address']
    code = data[text['offset']:text['offset']+text['size']]
    sources, methods, ctors = P['load_methods'](deps)
    pending = set(methods) - set(previous_matches())
    require(len(pending) == 5825, 'previous visitor placements')
    defaults = {row['start'] for row in json.loads(
        (P['DEFAULTS'] / 'census.json').read_bytes())['records']}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def witness(a):
        require(a not in methods, 'visitor as witness')
        return code[a-base:ends[a]-base]

    slot, template = P['fixed_targets'](data, ro, rel_map, witness)
    for start, (body, fields) in ctors.items():
        require(P['compare'](body, witness(start), fields)['relocation_qualified'], 'constructor')

    def table(t):
        if not relro['address'] <= t <= relro['address'] + relro['size'] - 32:
            return None
        off = relro['offset'] + t - relro['address']
        if struct.unpack_from('<QQQ', data, off) != (0, 0, 1) or rel_map.get(t+24) in methods:
            return None
        return P['PRIOR']['resolve_expected_vtable'](data, text, ro, relro, rel_map, ends, t)

    @functools.cache
    def peer(a):
        if a in methods or a not in ends or not 80 <= ends[a]-a <= 512:
            return None
        tables, displays, errors = {}, {}, {}
        for kind, site, dest in decode(witness(a), a, decoder):
            if kind == 'branch':
                if dest in ctors:
                    errors[dest] = site
            elif dest in ends and dest not in methods and witness(dest) == DISPLAY:
                displays[dest] = site
            elif info := table(dest):
                tables[dest] = site, info
        if len(tables) == len(displays) == len(errors) == 1:
            (vt, (vsite, info)), = tables.items()
            (disp, dsite), = displays.items()
            (ctor, csite), = errors.items()
            return (vt, slot, disp, template, ctor), dict(
                peer=a, peer_sha256=digest(witness(a)), vtable_site=vsite,
                display_site=dsite, error_site=csite, **info)

    options = defaultdict(lambda: defaultdict(list))
    for caller, calls in P['direct_edges'](code, base, ends, methods):
        targets = pending.intersection(calls)
        if not targets:
            continue
        raw = witness(caller)
        for kind, site, dest in decode(raw, caller, decoder):
            if kind != 'branch' or dest == caller or not (result := peer(dest)):
                continue
            bindings, proof = result
            for target in sorted(targets):
                options[target][bindings].append(dict(
                    caller=caller, caller_sha256=digest(raw), distinct_visitors=len(calls),
                    peer_edge=site, visitor_edge=calls[target], **proof))

    # Make one prediction per destination. No trial set or visitor body decides a binding.
    predictions = {a: next(iter(matches.items())) for a, matches in options.items() if len(matches) == 1}
    summary = Counter(pending=len(pending), candidates=len(options), ambiguous=len(options)-len(predictions),
                      predicted=len(predictions))
    out = bytearray()
    records, failed = [], []
    for a, (bindings, evidence) in sorted(predictions.items()):
        body = P['place'](sources[a], a, bindings)
        raw = code[a-base:ends[a]-base]
        require(len(body) == len(raw), 'FDE length')
        delta = [i for i, (x, y) in enumerate(zip(body, raw)) if x != y]
        uid = ('node115-serde-core-vis-' if a in defaults else 'node115-serde-core-vis2-') + f'{a:x}'
        item = dict(id=uid, start=a, length=len(body), method=methods[a], bindings=bindings,
                    witnesses=evidence, sha256=digest(body), unlinked_sha256=digest(sources[a][0]))
        if delta:
            failed.append(dict(**item, differing_offsets=delta, target_sha256=digest(raw)))
            summary.update(rejected=1, rejected_bytes=len(body), unequal_bytes=len(delta))
            continue
        records.append(dict(**item, offset=len(out)))
        out.extend(body)
        for idx in range(5):
            wrong = list(bindings)
            wrong[idx] += 8
            require(P['place'](sources[a], a, wrong) != raw, 'shifted reference')
        summary.update(exact=1, bytes=len(body), controls=5,
                       unlinked_equal_bytes=sum(x == y for x, y in zip(sources[a][0], raw)))
    print(dict(summary))
    doc = dict(target_sha256=P['TARGET'], summary=dict(summary), linked_sha256=digest(out),
               records=records, rejected=failed)
    return {'linked-code.bin': bytes(out), 'linked-comparison.json': (json.dumps(doc, indent=1)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', type=Path, help='rebuild the three locked harnesses offline')
    parser.add_argument('--output', type=Path, help='write the results instead of verifying')
    args = parser.parse_args()
    for name, content in replay(P['build'](args.build_dir) if args.build_dir else None).items():
        if args.output:
            (args.output / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, name)
        print(digest(content), name)
