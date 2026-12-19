"""Caller- and data-backed function inventory of evm in node #115 (issue 3918).

Reuses the whole-.text reference graph of RE-011-i3922-evm-rpc-owned-inventory. Roots are the
functions that load an l1/src/evm panic Location plus the functions RE-001 proves to be evm,
frozen in roots.tsv (--freeze-roots rebuilds it from owners.tsv.gz). Lists every function
reachable only through the roots and classes it. --registry adds a cross-check against the
current byte-window registry, which changes over time and is therefore not part of the replay.
Static reads of the target only. See README.md.
"""
import argparse
import collections
import gzip
import hashlib
import importlib.util
import sys
from pathlib import Path

PKT = Path(__file__).resolve().parent
ROOT = PKT.parents[2]
GRAPH = ROOT / 'research/work-items/RE-011-i3922-evm-rpc-owned-inventory/inventory.py'
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
spec = importlib.util.spec_from_file_location('evm_rpc_inventory', GRAPH)
base = importlib.util.module_from_spec(spec)
sys.modules['evm_rpc_inventory'] = base
spec.loader.exec_module(base)
byte_progress = base.byte_progress
OWN = ('evm',)


def owners():
    rows = {}
    with gzip.open(OWNERS, 'rt') as fh:
        head = fh.readline().rstrip('\n').split('\t')
        for line in fh:
            r = dict(zip(head, line.rstrip('\n').split('\t')))
            rows[int(r['start_va'], 16)] = r
    return rows


def freeze():
    own = owners()
    rows = sorted((f, r['rule']) for f, r in own.items() if r['class'] == 'proved' and r['owner'] == 'component:evm')
    text = 'start\trule\n' + ''.join('%#x\t%s\n' % r for r in rows)
    (PKT / 'roots.tsv').write_text(text)
    print('roots.tsv: %d rows from owners.tsv.gz sha256 %s' % (len(rows), hashlib.sha256(OWNERS.read_bytes()).hexdigest()))


def frozen():
    lines = (PKT / 'roots.tsv').read_text().splitlines()[1:]
    return dict((int(a, 16), b) for a, b in (l.split('\t') for l in lines))


def classify(g, located, proved, owned):
    core = set(located) | set(proved)
    rows = []
    for f in owned:
        src = sorted({base.crate(p) for p in g.sources(f)})
        other = [c for c in src if c not in ('l1', 'std')]
        ref = g.referrers(f)
        if f in located:
            kind = 'evm-source'
        elif f in proved:
            kind = 'proved-owner'
        elif other:
            kind = 'names-other-source'
        elif ref and ref <= core:
            kind = 'evm-referrers-only'
        else:
            kind = 'unattributed'
        rows.append((f, g.end[f], kind, ','.join(src) or '-',
                     ' '.join(hex(r) for r in sorted(ref)[:4]), len(ref)))
    return rows


def render(rows):
    lines = ['start\tend\tbytes\tclass\tsource_crates\tfirst_referrers\treferrers']
    lines += ['%#x\t%#x\t%d\t%s\t%s\t%s\t%d' % (a, b, b - a, k, s, r, n) for a, b, k, s, r, n in rows]
    return '\n'.join(lines) + '\n'


def table(rows):
    print('  %-20s %6s %10s' % ('class', 'fns', 'bytes'))
    for kind in sorted({r[2] for r in rows}):
        part = [r for r in rows if r[2] == kind]
        print('  %-20s %6d %10d' % (kind, len(part), sum(r[1] - r[0] for r in part)))


def tag(w):
    if not w:
        return '-'
    return w['component'] + ('/' + w['dependency'] if w.get('dependency') else '')


def registry(g, rows, roots):
    windows = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    print('registry cross-check (changes with the registry; not replayed by the test)')
    print('  %-20s %-22s %6s %10s' % ('class', 'registered as', 'fns', 'bytes'))
    c, b = collections.Counter(), collections.Counter()
    for r in rows:
        w = windows.get(r[0])
        k = (r[2], (w['component'] + ('/dep' if w.get('dependency') else '')) if w else 'not registered')
        c[k] += 1
        b[k] += r[1] - r[0]
    for k in sorted(c):
        print('  %-20s %-22s %6d %10d' % (k + (c[k], b[k])))
    inside = {r[0] for r in rows}
    print('roots registered under another component:')
    for f in sorted(roots):
        w = windows.get(f)
        if w and w['component'] != 'evm':
            print('  %#x %d %s %s %s' % (f, g.end[f] - f, roots[f], tag(w), w['label'][:80]))
    print('first-party windows of other components whose referrers are all roots:')
    for r in rows:
        w = windows.get(r[0])
        if r[2] == 'evm-referrers-only' and w and w['component'] != 'evm' and not w.get('dependency'):
            print('  %#x %d %s %s' % (r[0], r[1] - r[0], tag(w), w['label'][:80]))
    out = [s for s, w in windows.items() if w['component'] == 'evm' and s in g.end and s not in inside]
    fp = [s for s in out if not windows[s].get('dependency')]
    print('evm windows outside the dominated set: %d (%d B), of them first-party %d (%d B)' % (
        len(out), sum(g.end[s] - s for s in out), len(fp), sum(g.end[s] - s for s in fp)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true', help='rewrite inventory.tsv')
    ap.add_argument('--freeze-roots', action='store_true', help='rebuild roots.tsv from owners.tsv.gz')
    ap.add_argument('--registry', action='store_true', help='cross-check against the current registry')
    args = ap.parse_args()
    if args.freeze_roots:
        return freeze()
    data = base.TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != base.SHA:
        raise SystemExit('wrong target')
    g = base.Graph(data)
    rules = frozen()
    located = sorted(f for f in g.starts if any(p.startswith('l1/src/evm/') for p in g.sources(f)))
    proved = sorted(rules)
    missing = [f for f in proved if f not in g.end]
    if missing:
        raise SystemExit('roots without FDE: %s' % missing[:5])
    print('graph: %d FDEs, %d cut points, %d edges' % (len(g.starts), len(g.cuts), sum(map(len, g.edges.values()))))
    print('l1/src/evm functions: %d, %d B' % (len(located), sum(g.end[f] - f for f in located)))
    for f in located:
        print('  %#x %d %s %s' % (f, g.end[f] - f, ' '.join(sorted(p for p in g.sources(f) if p.startswith('l1/src/evm/'))),
              'also RE-001 proved evm' if f in rules else 'not proved evm by RE-001'))
    print('RE-001 proved component:evm (roots.tsv): %d, %d B' % (len(proved), sum(g.end[f] - f for f in proved)))
    print('  rules: %s' % sorted(collections.Counter(rules.values()).items()))
    roots = dict((f, rules.get(f, 'l1/src/evm Location')) for f in set(located) | set(proved))
    print('roots: %d, %d B' % (len(roots), sum(g.end[f] - f for f in roots)))
    owned = g.dominated(sorted(roots))
    rows = classify(g, set(located), set(proved), owned)
    print('reachable only through roots (roots included): %d functions, %d B' % (len(rows), sum(r[1] - r[0] for r in rows)))
    table(rows)
    control = g.dominated(located)
    print('control: the l1/src/evm roots alone dominate %d functions (fewer than %d)' % (len(control), len(owned)))
    if not len(control) < len(owned):
        raise SystemExit('control failed')
    text = render(rows)
    if args.write:
        (PKT / 'inventory.tsv').write_text(text)
    elif (PKT / 'inventory.tsv').read_text() != text:
        raise SystemExit('inventory.tsv differs')
    print('inventory.tsv sha256 ' + hashlib.sha256(text.encode()).hexdigest())
    if args.registry:
        registry(g, rows, roots)


if __name__ == '__main__':
    main()
