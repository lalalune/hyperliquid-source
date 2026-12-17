"""Predict visit_u8 fields from an alternate visitor branch of an outside dispatcher."""
import argparse
import bisect
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
LABEL = HERE.with_name('RE-002-node115-serde-visitor-label-link')
G = runpy.run_path(str(HERE.with_name('RE-002-node115-serde-visitor-got-link') / 'rebuild.py'))
P = G['P']
require, digest = P['require'], P['digest']


def branches(data, text, ends, methods, relocations, wanted):
    """Decode only candidate callers and their alternate paths, stopping at visitors."""
    got, = (s for s in P['PRIOR']['sections'](data) if s['name'] == '.got')
    lo, hi = got['address'], got['address'] + got['size']
    base = text['address']
    image = data[text['offset']:text['offset']+text['size']]
    starts = sorted(ends)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def target(site, size):
        offset = site + size - base
        addr = site + size + struct.unpack_from('<i', image, offset-4)[0]
        if size == 5:
            return addr, 0
        if lo <= addr <= hi-8 and not addr % 8:
            return relocations.get(addr), addr
        return None, None

    @lru_cache(None)
    def outgoing(a):
        if a not in ends or a in methods:
            return ()
        result = []
        raw = image[a-base:ends[a]-base]
        for site, size, insn, _ in decoder.disasm_lite(raw, a):
            if insn not in ('call', 'jmp'):
                continue
            pos = site-a
            if ((size == 5 and raw[pos] in (0xe8, 0xe9)) or
                    (size == 6 and raw[pos:pos+2] in (b'\xff\x15', b'\xff\x25'))):
                dest, slot = target(site, size)
                if dest in ends and dest != a:
                    result.append((a, site, slot, dest))
        return tuple(result)

    # Opcode hits are only a prefilter. Neither scan accepts an instruction
    # until decoding from the start of its outside FDE has reached it.
    def inbound(destinations):
        candidates = set()
        for m in re.compile(b'(?=([\xe8\xe9]|\xff[\x15\x25]))').finditer(image, 0, len(image)-5):
            site, size = base + m.start(), len(m[1])+4
            dest, _ = target(site, size)
            if dest not in destinations:
                continue
            i = bisect.bisect_right(starts, site)-1
            if i >= 0 and site+size <= ends[starts[i]]:
                candidates.add(starts[i])
        return [e for a in sorted(candidates) for e in outgoing(a) if e[-1] in destinations]

    arms = defaultdict(list)
    for e in inbound(wanted):
        arms[e[0]].append(e)
    roots = inbound(arms)
    for left in roots:
        root, _, _, parent = left
        for right in outgoing(root):
            other = right[-1]
            if other in (root, parent) or other in methods:
                continue
            for middle in outgoing(other):
                t = middle[-1]
                if methods.get(t) == 'bytes':
                    path = (right, middle)
                    for final in arms[parent]:
                        yield (left, final), path
                if t not in methods and t not in (root, parent):
                    for end in outgoing(t):
                        if methods.get(end[-1]) == 'bytes':
                            path = (right, middle, end)
                            for final in arms[parent]:
                                yield (left, final), path


def inputs():
    data = (P['ROOT'] / P['PRIOR']['TARGET']).read_bytes()
    require(digest(data) == P['TARGET'], 'node #115')
    text, ro, relro, relocs, _, ends = P['PRIOR']['load_node115_elf'](data)
    return data, text, ro, relro, relocs, ends


def previous(methods):
    pending = G['outstanding'](methods)
    old = LABEL.with_name('RE-002-node115-serde-visitor-got-link')
    for row in json.loads((old / 'linked-comparison.json').read_bytes())['records']:
        pending.remove(row['start'])
    used = json.loads((LABEL / 'linked-comparison.json').read_bytes())['records']
    for row in used:
        pending.remove(row['start'])
    require(len(pending) == 4321, 'prior coverage')
    protected = {row['u8_witness'] for row in used}
    targets = {a for a in pending if methods[a] == 'u8'} - protected
    require(len(targets) == 1928, 'target set')
    return targets, {row['start'] for row in used}


def predict(clean, text, ro, relro, relocs, ends, sources, methods, ctors, targets, excluded):
    origin = text['offset'] - text['address']

    def witness(a):
        require(a not in targets, 'measured witness')
        return clean[a+origin:ends[a]+origin]

    def tail(a):
        body, fields = sources[a]
        return body[fields[-1][0]+4:]

    slot, template = P['fixed_targets'](clean, ro, relocs, witness)
    for a, (body, fields) in ctors.items():
        require(P['compare'](body, witness(a), fields)['relocation_qualified'], 'constructor')

    @lru_cache(None)
    def authenticate(a):
        require(a not in excluded and methods[a] == 'bytes', 'witness provenance')
        raw = witness(a)
        bound = tuple(a+o-add+struct.unpack_from('<i', raw, o)[0] for o, _, add in sources[a][1])
        table, got, display, message, ctor = bound
        require((got, message) == (slot, template) and ctor in ctors, 'fixed targets')
        require(witness(display) == bytes.fromhex('488b07488b4f08488b49184889c7ffe1'), 'Display')
        require(P['PRIOR']['resolve_expected_vtable'](clean, text, ro, relro, relocs, ends, table),
                'expected-value table')
        require(P['place'](sources[a], a, bound) == raw, 'witness source')
        return bound

    paths = defaultdict(list)
    shapes = set()
    for left, right in branches(clean, text, ends, methods, relocs, targets):
        a, v = left[-1][-1], right[-1][-1]
        if v in excluded or abs(a-v) >= G['LIMIT']:
            continue
        if len(sources[v][0]) != len(sources[a][0])+1:
            continue
        shapes.add(a)
        if tail(a) != tail(v):
            continue
        rank = (len(right), abs(right[0][1]-left[0][1]))
        paths[a].append((rank, left, right))

    plan, ambiguous = {}, []
    for a, options in sorted(paths.items()):
        rank, left, right = min(options)
        best = {path[-1][-1] for score, _, path in options if score == rank}
        if len(best) != 1:
            ambiguous.append(dict(start=a, rank=rank, witnesses=sorted(best)))
            continue
        v, = best
        bound = authenticate(v)
        plan[a] = (left, right, len(options), bound, P['place'](sources[a], a, bound))
    return plan, ambiguous, len(shapes)


def replay(deps):
    image, text, ro, relro, relocs, ends = inputs()
    sources, methods, ctors = P['load_methods'](deps)
    targets, excluded = previous(methods)
    origin = text['offset'] - text['address']
    clean = bytearray(image)
    for a in targets:
        require(len(sources[a][0]) == ends[a]-a, 'u8 extent')
        clean[a+origin:ends[a]+origin] = bytes(ends[a]-a)
    plan, ambiguous, shapes = predict(bytes(clean), text, ro, relro, relocs, ends, sources,
                                      methods, ctors, targets, excluded)
    defaults = {r['start'] for r in json.loads((P['DEFAULTS'] / 'census.json').read_bytes())['records']}
    stats = Counter(eligible=len(targets), length_match=shapes, tied=len(ambiguous), proposed=len(plan))
    records, rejected, code = [], [], bytearray()
    for a, (left, right, count, bound, placed) in plan.items():
        raw = image[a+origin:ends[a]+origin]
        prefix = 'node115-serde-core-vis-' if a in defaults else 'node115-serde-core-vis2-'
        item = dict(id=prefix+f'{a:x}', start=a, length=len(raw), u8_path=left, bytes_path=right,
                    alternatives=count, bindings=bound, unlinked_sha256=digest(sources[a][0]),
                    sha256=digest(placed))
        if raw != placed:
            diff = [i for i, (x, y) in enumerate(zip(raw, placed, strict=True)) if x != y]
            rejected.append(dict(**item, target_sha256=digest(raw), differing_offsets=diff))
            stats.update(rejected=1, rejected_bytes=len(raw), unequal_bytes=len(diff))
            continue
        for i in range(5):
            wrong = list(bound)
            wrong[i] += 8
            require(P['place'](sources[a], a, wrong) != raw, 'shifted operand control')
        stats.update(exact=1, exact_bytes=len(raw), controls=5,
                     unlinked_equal_bytes=sum(x == y for x, y in zip(sources[a][0], raw, strict=True)))
        stats['defaults' if a in defaults else 'layouts'] += 1
        stats['two_edges' if len(right) == 2 else 'three_edges'] += 1
        records.append(dict(**item, offset=len(code)))
        code.extend(placed)
    print(dict(stats))
    report = dict(target_sha256=P['TARGET'], linked_sha256=digest(code), summary=dict(stats),
                  edge_format=['caller', 'instruction', 'GOT slot or zero', 'destination'],
                  records=records, rejected=rejected, tied=ambiguous)
    return {'linked-code.bin': bytes(code),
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
