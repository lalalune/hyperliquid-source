"""Which hl-node #115 functions are reached only through Exchange<Aux>::abci_hash?

Reads the ELF as data. Run from the repository root.
  reach.py           write reach.tsv, summary.json and owner-leads.tsv
  reach.py --check   recompute the ELF-derived columns (start to unknown_pointer) and counts and
                     compare them with the committed files; registry columns are a snapshot
  reach.py --controls  print the negative controls kept in offline.log

Edges: direct and GOT-resolved calls and jumps, LEAs of function addresses (all from the FDE
decoder of RE-001-node115-fde-component-ownership), and LEAs of a trait-vtable-shaped table
(the parser of RE-009-node115-abci-vtable-census), which reach every drop and method slot.
A RELATIVE pointer to a function from any other .data.rel.ro or .data word (not .got, not a
parsed table) is an unknown referrer, and so is a table whose own address is stored in data
(each of its slot functions). The strict set treats each such function as an extra entry from
outside.
"""
import collections
import glob
import gzip
import json
import sys
from pathlib import Path

sys.path.insert(0, 'tools')
sys.path.insert(0, 'research/work-items/RE-001-node115-fde-component-ownership')
sys.path.insert(0, 'research/work-items/RE-009-node115-abci-vtable-census')
import census
import ownership
from x86_115 import load_image

HERE = Path(__file__).resolve().parent
ENTRIES = {0x269a1b0: 'Exchange<NoopAux>::abci_hash (CGU 1)', 0x4e34320: 'Exchange<LiveAux>::abci_hash',
           0x4e34ce0: 'Exchange<NoopAux>::abci_hash (CGU 2)'}
OWNERS = 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'


def closure(start, edges, skip=()):
    seen, stack = set(start), list(start)
    while stack:
        for y in edges.get(stack.pop(), ()):
            if y not in seen and y not in skip:
                seen.add(y)
                stack.append(y)
    return seen


def analyse():
    image, fdes, rows = ownership.graph(4)
    img = load_image()
    extent = dict(fdes)
    starts = set(extent)
    tables = {va: ([drop] if drop else []) + methods for va, drop, _, _, methods in census.tables(img)}
    table_slots = set()
    for va, (drop, size, align, methods) in ((va, (d, s, a, m)) for va, d, s, a, m in census.tables(img)):
        table_slots.update(range(va, va + 24 + 8 * len(methods), 8))
    fwd = collections.defaultdict(set)
    kinds = collections.Counter()
    for start, branches, taken, data_refs, _ in rows:
        for t in branches | taken:
            if t in starts and t != start:
                fwd[start].add(t)
                kinds['code edge'] += 1
        for d in data_refs:
            if d in tables:
                fwd[start].update(tables[d])
                kinds['table edge'] += 1
    unknown = set()
    for place, target in image.relative.items():
        if target in starts and place not in table_slots and not image.within(place, '.got')                 and not image.within(place, '.text'):
            unknown.add(target)
    for place, target in image.relative.items():
        if target in tables and not image.within(place, '.got'):
            unknown.update(tables[target])
            kinds['table address stored in data'] += 1
    ref = collections.defaultdict(set)
    for a, bs in fwd.items():
        for b in bs:
            ref[b].add(a)
    entry = set(ENTRIES)
    for e in entry:
        assert e in starts, hex(e)
    below = closure(entry, fwd) - entry
    outside_roots = {s for s in starts if not ref.get(s)} - entry - below
    open_set = closure(outside_roots, fwd, entry) & below
    exclusive = below - open_set
    strict = exclusive - closure(unknown & exclusive, fwd, entry)
    code_only = collections.defaultdict(set)
    for start, branches, taken, _, _ in rows:
        code_only[start].update(t for t in branches | taken if t in starts and t != start)
    return dict(extent=extent, below=below, exclusive=exclusive, strict=strict, unknown=unknown,
                kinds=kinds, ref=ref, open_set=open_set, code_only=closure(entry, code_only) - entry)


def registry():
    out = {}
    for p in sorted(glob.glob('research/byte-windows/*.json')):
        for w in json.load(open(p)).get('windows', []):
            if w['target'] == 'node115':
                out[w['start']] = (w['component'], w.get('dependency') or '', w['label'])
    return out


def owners():
    out = {}
    with gzip.open(OWNERS, 'rt') as f:
        for line in f:
            r = line.rstrip('\n').split('\t')
            if r[0].startswith('0x'):
                out[int(r[0], 16)] = (r[4], r[5])
    return out


def build():
    a = analyse()
    reg, own = registry(), owners()
    lines = ['start\tend\tsize\tstrict\tunknown_pointer\troot_label\tregistered\tdependency\towners_class\towners_owner']
    for s in sorted(a['below']):
        e = a['extent'][s]
        c, dep, label = reg.get(s, ('', '', ''))
        oc, oo = own.get(s, ('', ''))
        lines.append('\t'.join([hex(s), hex(e), str(e - s), '1' if s in a['strict'] else '0',
                                '1' if s in a['unknown'] else '0',
                                '1' if label.startswith('Root ') else '0', c, dep, oc, oo]))
    tsv = '\n'.join(lines) + '\n'

    def count(sel):
        return dict(functions=len(sel), bytes=sum(a['extent'][s] - s for s in sel))
    roots = {s for s in a['below'] if reg.get(s, ('', '', ''))[2].startswith('Root ')}
    strict = a['strict']
    by = collections.Counter()
    by_b = collections.Counter()
    for s in strict:
        c, dep, _ = reg.get(s, ('', '', ''))
        k = ('registered ' + c + (' (dependency)' if dep else '')) if c else 'uncompared, owners.tsv ' + (own.get(s, ('', ''))[1] or own.get(s, ('unknown', ''))[0])
        by[k] += 1
        by_b[k] += a['extent'][s] - s
    summary = dict(
        entries={hex(k): v for k, v in sorted(ENTRIES.items())},
        edges=dict(a['kinds']),
        reached_below_entries=count(a['below']),
        reached_only_through_entries=count(a['exclusive']),
        strict_only_through_entries=count(strict),
        root_labelled_windows=dict(count(roots), strict=len(roots & strict)),
        strict_by_status={k: dict(functions=by[k], bytes=by_b[k]) for k in sorted(by, key=lambda k: (-by_b[k], k))},
    )
    leads = ['start\tend\tregistered\tlabel']
    for st in sorted(strict):
        c, dep, label = reg.get(st, ('', '', ''))
        if c and c != 'abci' and not dep:
            leads.append('\t'.join([hex(st), hex(a['extent'][st]), c, label[:160]]))
    return tsv, json.dumps(summary, indent=1, sort_keys=True) + '\n', '\n'.join(leads) + '\n'


def controls():
    a = analyse()
    reg = registry()
    roots = {s for s in a['below'] if reg.get(s, ('', '', ''))[2].startswith('Root ')}
    print('control: root-labelled windows reached with code edges only:', len(roots & a['code_only']), 'of', len(roots))
    shared = sorted(a['open_set'], key=lambda s: -len(a['ref'][s]))[:5]
    for s in shared:
        outside = [r for r in a['ref'][s] if r not in a['below'] and r not in ENTRIES]
        print('control: shared %s has %d referrers, %d outside the entries, strict=%s registered=%s' % (
            hex(s), len(a['ref'][s]), len(outside), s in a['strict'], reg.get(s, ('-', '', ''))[0]))
    print('control: unknown-referrer functions in the whole image:', len(a['unknown']),
          'in the exclusive set:', len(a['unknown'] & a['exclusive']))


def main():
    if '--controls' in sys.argv:
        controls()
        return
    tsv, summary, leads = build()
    if '--check' in sys.argv:
        def elf(text):
            return [line.split('\t')[:5] for line in text.splitlines()]

        def elf_summary(text):
            d = json.loads(text)
            return [d[k] for k in ('entries', 'edges', 'reached_below_entries', 'reached_only_through_entries',
                                   'strict_only_through_entries')]
        ok = (elf((HERE / 'reach.tsv').read_text()) == elf(tsv)
              and elf_summary((HERE / 'summary.json').read_text()) == elf_summary(summary))
        print('check', 'ok' if ok else 'DIFFERS')
        sys.exit(0 if ok else 1)
    (HERE / 'reach.tsv').write_text(tsv)
    (HERE / 'summary.json').write_text(summary)
    (HERE / 'owner-leads.tsv').write_text(leads)
    print(summary)


if __name__ == '__main__':
    main()
