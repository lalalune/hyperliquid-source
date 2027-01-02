"""RE-001 #3929. Reconstruct a disjoint L1 work set and its open call boundary."""
import argparse
import csv
import hashlib
import json
import struct
import subprocess
import sys
from collections import Counter, defaultdict, deque
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = '7b56eb22394aebca03c9651c4c6216119fa96d0e'
LANE = 'action-wire action-dispatch exchange orderbook risk assets fees vaults'.split()
for folder in ('fde-component-ownership', 'residual-twin-classes', 'decoder-type-names'):
    sys.path.insert(0, str(HERE.parent / ('RE-001-node115-' + folder)))
import ownership as own
import classes
import decoders


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def catalogue(image, extent):
    data = subprocess.check_output(['git', 'show', BASE + ':research/catalogue/byte-coverage.json'], cwd=ROOT)
    doc = json.loads(data)
    registered, skipped = {}, []
    for w in doc['windows'] + doc['extent_mismatches']:
        if w['target'] != 'node115':
            continue
        a, b = w['start'], w['end']
        if extent.get(a) != b:
            skipped.append(w['id'])
            check(w.get('dependency') or w['component'] not in LANE, w['id'])
            continue
        off = image.offset(a)
        check(a not in registered and sha(image.data[off:off+b-a]) == w['target_body_sha256'], w['id'])
        kind = ('extent' if w.get('comparison_mode') == 'extent-mismatch' else
                'raw' if w['raw_equal'] else 'reloc' if w['relocation_qualified'] else 'different')
        registered[a] = (w.get('dependency') or w['component'], kind, bool(w.get('dependency')))
    return registered, sha(data), skipped


def mapped(extent):
    result = defaultdict(dict)
    for c in LANE:
        path, = sorted(HERE.parent.glob('RE-*-node115-' + c + '-mapped-inventory/inventory.tsv'))
        with path.open() as stream:
            for r in csv.DictReader(stream, delimiter='\t'):
                a, b = int(r['start_va'], 16), int(r['end_va'], 16)
                check(extent.get(a) == b and c not in result[a], r)
                result[a][c] = r.get('categories', r.get('sources'))
    return result


def table_slots(im, base, pointers):
    """Recognize only an explicitly referenced header, never infer constructors by proximity."""
    if not im.within(base, '.data.rel.ro') or base % 8 or base + 24 not in pointers:
        return []
    drop, size, align = struct.unpack_from('<QQQ', im.data, im.offset(base))
    if (base not in pointers and (base in im.relative or drop)) or (
            base + 8 in im.relative or base + 16 in im.relative or
            not 1 <= align <= 4096 or align & (align - 1) or size % align or size > 1 << 32):
        return []
    slots = [base] if base in pointers else []
    at = base + 24
    # A contiguous run can include the next object's drop pointer. Only slot zero
    # has a fixed offset. Keep subsequent slots as a separate sensitivity set.
    while at in pointers:
        slots.append(at)
        at += 8
    return slots


def graph(im, extent, rows):
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    locations = im.locations()
    paths = {p: own.component(f, components) for p, f in locations.items()}
    ptr = {p: a for p, a in im.relative.items() if a in extent and not im.within(p, '.got')}
    slots, edges, incoming, loc, names, outside = [defaultdict(set) for _ in range(6)]
    for p, a in ptr.items():
        slots[a].add(p)
    for a, branches, taken, refs, missing in rows:
        check(not missing, hex(a))
        for kind, dests in [('B', branches), ('A', taken)]:
            for b in dests:
                if b in extent:
                    edges[a].add((b, kind))
                else:
                    outside[a].add((b, kind))
        for p in refs:
            if paths.get(p):
                loc[a].add((paths[p], p))
            elif p in im.relative:
                t = decoders.text(im, p)
                if t and decoders.NAMED.fullmatch(t):
                    names[a].add((p, t))
            table = table_slots(im, p, ptr)
            if p in ptr and not table:
                edges[a].add((ptr[p], f'P{p:x}'))
            for q in table:
                tag = 'V' if q <= p + 24 else 'T'
                edges[a].add((ptr[q], f'{tag}{p:x}+{q-p:x}'))
        for b, kind in edges[a]:
            if b != a:
                incoming[b].add((a, kind))
    return edges, incoming, loc, names, slots, outside


def walk(starts, edges, stops, modes):
    seen = {a: (0, 0, '-') for a in sorted(starts)}
    queue = deque(seen)
    while queue:
        a = queue.popleft()
        for b, kind in sorted(edges.get(a, ())):
            if kind[0] not in modes or b in seen:
                continue
            seen[b] = (seen[a][0]+1, a, kind)
            if b not in stops:
                queue.append(b)
    return seen


def join(values):
    return '|'.join(sorted(set(values))) or '-'


def build(im, fdes, rows):
    extent = dict(fdes)
    reg, digest, skipped = catalogue(im, extent)
    maps = mapped(extent)
    edges, inc, loc, names, slots, outside = graph(im, extent, rows)
    owner = {a: c for a, (c, _, dep) in reg.items() if not dep}
    basis = dict.fromkeys(owner, 'registry')
    # Use mapped entry evidence and independent references together. Do not
    # propagate ownership transitively across the unknown part of the graph.
    anchors = owner.copy()
    for a, scopes in maps.items():
        if a in reg:
            continue
        if 'three_router' in scopes.get('action-dispatch', ''):
            anchors[a] = 'action-dispatch'
            basis[a] = 'router'
    for a, c in [(0x36a5440, 'fees'), (0x51ad190, 'orderbook')]:
        check(a not in reg and c in maps[a], hex(a))
        anchors[a] = c
        basis[a] = 'literal'
    check(any(t == 'struct FeeTrial with 3 elements' for _, t in names[0x31d8560])
          and (0x36a5440, 'B') in edges[0x31d8560] and 0x31d8560 not in reg, 'FeeTrial')
    anchors[0x31d8560] = 'fees'
    basis[0x31d8560] = 'literal'
    owner.update(anchors)
    for a, scopes in maps.items():
        if a in reg or a in anchors or len(scopes) != 1:
            continue
        c, reason = next(iter(scopes.items()))
        evidence = {name for name, _ in loc.get(a, ())}
        if evidence - {c} or not any(k in reason for k in ('src_cited', 'closure', 'location_census_owned')):
            continue
        connected = {anchors[b] for b, k in inc.get(a, set()) | edges.get(a, set())
                     if b in anchors and k[0] in 'BAPV'}
        if connected == {c} or evidence == {c} and c in connected:
            owner[a] = c
            basis[a] = 'map+xref'
    members = {c: {a for a in owner if owner[a] == c} for c in LANE}
    stops = set(reg) | set(owner)
    check(sum(map(len, members.values())) == len(set.union(*members.values())), 'duplicate')
    check({a for a, k in inc[0x36a5440] if k == 'B'} == {0x304f770, 0x30673b0, 0x31d8560, 0x337dc30},
          'fee parents')
    check((0x3714110, 'P64fb8b0') in edges[0x369a210], 'lazy initializer')
    check(walk({1}, {1: {(2, 'P0')}, 2: {(3, 'B')}, 3: {(4, 'B')}}, {3}, 'BP').keys()
          == {1, 2, 3}, 'terminal stop')
    check((0x51002f0, 'V64a1bd8+18') in edges[0x5101b80] and (0x51ad190, 'B') in edges[0x51002f0],
          'orderbook formatter path')
    check(0x30673b0 not in owner, 'caller alone must not grant ownership')
    labels = defaultdict(set)
    for a in names:
        if a in anchors:
            for _, t in names[a]:
                labels[t].add(anchors[a])
    refs = defaultdict(dict)
    stats = {}
    for c, roots in members.items():
        direct = walk(roots, edges, stops, 'B')
        full = walk(roots, edges, stops, 'BAPV')
        extra = walk(roots, edges, stops, 'BAPVT')
        for a, (depth, parent, kind) in extra.items():
            refs[a][c] = ('root' if not depth else
                          f'{"D" if a in direct else "F" if a in full else "T"}{depth}:{parent:x}:{kind}')
        internal = set(full) - stops
        terminal = (set(full) & stops) - roots
        stats[c] = dict(proposed=len(roots), bytes=sum(extent[a]-a for a in roots),
                        basis=Counter(basis[a] for a in roots),
                        comparison=Counter(reg[a][1] if a in reg else 'open' for a in roots),
                        open_via_branch=len(set(direct)-stops), open_via_additional_refs=len(internal-set(direct)),
                        open_via_possible_table_tail=len(set(extra)-set(full)-stops),
                        terminal=Counter(reg[b][0] if b in reg else owner[b] for b in terminal),
                        outside_exact_starts=Counter('.plt' if im.within(b, '.plt') else
                                                     'text_other' if im.within(b, '.text') else 'other'
                                                     for a in roots | internal for b, _ in outside.get(a, ())))
    # Preserve the negative space too, including stale allocations and inliners.
    interest = set(refs) | set(maps) | {a for a, hits in loc.items() if any(c in LANE for c, _ in hits)}
    interest.update(b for a in owner if owner[a] in LANE for b, _ in inc.get(a, ()))
    for a, hits in names.items():
        if any(labels[t].intersection(LANE) for _, t in hits):
            interest.add(a)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    twins, groups = {}, {}
    lines = ['start_va\tend_va\tallocation\tbasis\tcomparison\tshape_va\tmapped\tlocations\tdecoder\tdata_slots\treferrer\tanchor_xref\tpaths']
    for a in sorted(interest):
        c = owner.get(a)
        comp, match, dep = reg.get(a, (c or '-', 'open', False))
        if c in LANE:
            off = im.offset(a)
            body = im.data[off:off+extent[a]-a]
            norm, complete = classes.normalize(md, body, a)
            check(complete, hex(a))
            twins[a] = groups.setdefault(sha(norm), a)
        incoming = sorted(inc.get(a, ()), key=lambda x: (anchors.get(x[0]) != c, x))
        incoming = [f'{b:x}:{k}' for b, k in incoming[:1]]
        witness = sorted(f'{direction}{b:x}:{k}' for direction, links in
                         [('from', inc), ('to', edges)] for b, k in links.get(a, ())
                         if c in LANE and anchors.get(b) == c and k[0] in 'BAPV')
        if basis.get(a) == 'map+xref':
            check(witness, hex(a))
        lines.append('\t'.join([hex(a), hex(extent[a]), comp, basis.get(a, 'dependency' if dep else '-'),
                                match, hex(twins[a]) if a in twins else '-',
                                join(f'{k}:{v}' for k, v in maps.get(a, {}).items()),
                                join(f'{k}:{p:x}' for k, p in loc.get(a, ())),
                                join(f'{p:x}:{t}' for p, t in names.get(a, ())),
                                join(f'{p:x}' for p in slots.get(a, ())), join(incoming), join(witness[:1]),
                                join(f'{k}={v}' for k, v in refs.get(a, {}).items())]))
    for c, roots in members.items():
        stats[c]['shapes'] = len({twins[a] for a in roots})
        stats[c]['shared_open_including_tails'] = sum(c in paths and len(paths) > 1
                                                        for a, paths in refs.items() if a not in stops)
        stats[c]['mapped_outside'] = Counter('dependency' if a in reg and reg[a][2] else
                                             'other_owner' if a in owner else 'unresolved'
                                             for a in maps if c in maps[a] and a not in roots)
    summary = dict(target_sha256=own.SHA, revision=BASE, catalogue_sha256=digest, fdes=len(extent),
                   non_exact_catalogue=skipped, components=stats, distinct_shapes=len(groups),
                   unique_open=len(set(refs)-stops))
    return {'members.tsv': '\n'.join(lines)+'\n', 'summary.json': json.dumps(summary, indent=2, sort_keys=True)+'\n'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = build(*own.graph(4))
    for filename, content in result.items():
        if args.write:
            (HERE / filename).write_text(content)
        else:
            check((HERE / filename).read_text() == content, filename)
        print(filename, sha(content.encode()))


if __name__ == '__main__':
    main()
