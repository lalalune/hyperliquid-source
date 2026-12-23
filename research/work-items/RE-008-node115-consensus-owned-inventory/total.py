"""Count consensus functions for total_function_windows from the inventory snapshot. See README.md.

counted = the backed classes of inventory.tsv, plus every caller-only row of candidates.tsv whose
callers (direct calls and data references, graph.py) are all counted, repeated until nothing changes.
Compared = counted rows with a relocation-qualified byte-coverage window of the same extent (research/catalogue,
regenerated on main; --write records it, the check compares only the function and byte counts).
"""
import csv
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
from graph import Graph  # noqa: E402
from inventory import BACKED, SHA  # noqa: E402


def rows(name):
    with (HERE / name).open() as handle:
        return [dict(r) for r in csv.DictReader(handle, delimiter='\t')]


def count(g, table, admit=('caller-only',)):
    cls = {int(r['start'], 16): r['class'] for r in table}
    counted = {s for s, c in cls.items() if c in BACKED}
    while True:
        new = {s for s, c in cls.items() if c in admit and s not in counted
               and g.callers_of.get(s) and g.callers_of[s] <= counted}
        if not new:
            return counted
        counted |= new


def summarize(table, counted, cov):
    cmp = {int(w['start'], 16) if isinstance(w['start'], str) else w['start']: w for w in cov
           if w['component'] == 'consensus' and w['target'] == 'node115'}
    by = {}
    for r in table:
        s, e = int(r['start'], 16), int(r['end'], 16)
        key = r['class'] if r['class'] in BACKED else ('private-callee' if s in counted else 'not-counted ' + r['class'])
        k = by.setdefault(key, {'functions': 0, 'bytes': 0, 'compared': 0, 'raw_equal': 0, 'compared_bytes': 0})
        k['functions'] += 1
        k['bytes'] += e - s
        w = cmp.get(s)
        end = w and (int(w['end'], 16) if isinstance(w['end'], str) else w['end'])
        if s in counted and w and end == e and w['relocation_qualified']:
            k['compared'] += 1
            k['raw_equal'] += bool(w['raw_equal'])
            k['compared_bytes'] += e - s
    tot = {f: sum(v[f] for k, v in by.items() if not k.startswith('not-counted')) for f in
           ('functions', 'bytes', 'compared', 'raw_equal', 'compared_bytes')}
    tot['normalized_only'] = tot['compared'] - tot['raw_equal']
    return {'target_sha256': SHA, 'by_class': dict(sorted(by.items())), 'total_function_windows': tot}


def main():
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA:
        sys.exit('wrong target digest')
    g = Graph(raw)
    table = rows('inventory.tsv') + rows('candidates.tsv')
    counted = count(g, table)
    cov = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())['windows']
    doc = summarize(table, counted, cov)
    text = json.dumps(doc, indent=1) + '\n'
    if '--write' in sys.argv:
        (HERE / 'summary.json').write_text(text)
    for k, v in doc['by_class'].items():
        print(k, v['functions'], v['bytes'], 'compared', v['compared'], 'raw', v['raw_equal'])
    t = doc['total_function_windows']
    print('counted', t['functions'], t['bytes'], 'compared', t['compared'], 'raw', t['raw_equal'], 'normalized', t['normalized_only'])
    saved = json.loads((HERE / 'summary.json').read_text()) if (HERE / 'summary.json').exists() else {}
    shape = lambda d: {k: (v['functions'], v['bytes']) for k, v in d.get('by_class', {}).items()}
    same = shape(saved) == shape(doc)
    if saved and saved['total_function_windows'] != t:
        print('compared counts moved since the snapshot (catalogue regenerated):', saved['total_function_windows']['compared'], '->', t['compared'])
    print('summary', 'matches' if same else 'DIFFERS')
    probe = min(s for s in counted if s not in {int(r['start'], 16) for r in table if r['class'] in BACKED})
    g.callers_of = {**g.callers_of, probe: g.callers_of[probe] | {0}}
    print('control foreign caller', 'rejected' if probe not in count(g, table) else 'ACCEPTED')
    sys.exit(not same)


if __name__ == '__main__':
    main()
