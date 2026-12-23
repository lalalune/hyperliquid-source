"""Transport function inventory for node 115: compared windows, extent mismatches and unregistered owner-table rows.

Usage: python3 inventory.py [--check]   (run from anywhere; paths are repo-relative)
"""
import bisect
import csv
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
COMPONENT = 'transport'


def registry_rows():
    files = sorted((ROOT / 'research/byte-windows').glob('*.json')) + [ROOT / 'research/byte-windows.json']
    files += [ROOT / s for s in json.loads((ROOT / 'research/byte-windows.json').read_text()).get('shards', [])
              if (ROOT / s) not in files]
    for f in files:
        d = json.loads(f.read_text())
        rows = d if isinstance(d, list) else d.get('windows', [])
        for r in rows:
            if isinstance(r, dict) and r.get('target') == 'node115' and 'start' in r and 'end' in r:
                yield r


def build():
    cov = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())
    compared = {w['id']: w for w in cov['windows'] if w['target'] == 'node115'}
    mism = {w['id']: w for w in cov['extent_mismatches'] if w['target'] == 'node115'}
    spans = []
    out = []
    for r in registry_rows():
        spans.append((r['start'], r['end'], r['id'], r['component'], r.get('dependency', '')))
        if r['component'] != COMPONENT or r.get('dependency'):
            continue
        if r['id'] in mism:
            out.append((r['start'], r['end'], 'extent-mismatch', r['id'], 'registered window; rebuild has the wrong size'))
        elif r['id'] in compared:
            w = compared[r['id']]
            state = 'compared-raw' if w['raw_equal'] else ('compared-relocation' if w['relocation_qualified'] else 'compared-differs')
            out.append((r['start'], r['end'], state, r['id'], 'registered window'))
        else:
            out.append((r['start'], r['end'], 'registered-not-in-catalogue', r['id'], 'registered after the committed catalogue was generated'))
    spans.sort()
    starts = [s[0] for s in spans]

    def covering(a, b):
        i = bisect.bisect_right(starts, a) - 1
        hits = []
        j = max(i - 64, 0)
        while j < len(spans) and spans[j][0] < b:
            if spans[j][1] > a:
                hits.append(spans[j])
            j += 1
        return hits

    reassigned = {}
    with open(HERE / 'reassigned.tsv') as fh:
        for row in csv.DictReader(fh, delimiter='	'):
            reassigned[int(row['start_va'], 16)] = row
    excluded = []
    with gzip.open(ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz', 'rt') as fh:
        for row in csv.DictReader(fh, delimiter='\t'):
            if row['owner'] != 'component:' + COMPONENT:
                continue
            a, b = int(row['start_va'], 16), int(row['end_va'], 16)
            hits = covering(a, b)
            if any(h[3] == COMPONENT and not h[4] for h in hits):
                continue
            if a in reassigned:
                r = reassigned[a]
                excluded.append((a, b, 'reassigned-reviewed', '', r['owner'] + ': ' + r['evidence']))
                continue
            if hits:
                h = hits[0]
                excluded.append((a, b, 'registered-elsewhere', h[2], h[3] + ('/' + h[4] if h[4] else '')))
                continue
            state = 'uncompared-proved' if row['class'] == 'proved' else 'uncompared-lead'
            out.append((a, b, state, '', row['rule'] + ': ' + row['evidence']))
    out.sort()
    excluded.sort()
    return out, excluded


def summary(out, excluded):
    states = ['compared-raw', 'compared-relocation', 'compared-differs', 'extent-mismatch', 'registered-not-in-catalogue', 'uncompared-proved', 'uncompared-lead']
    lines = []
    for s in states:
        rows = [r for r in out if r[2] == s]
        lines.append(f'{s}\t{len(rows)}\t{sum(r[1] - r[0] for r in rows)}')
    lines.append(f'total\t{len(out)}\t{sum(r[1] - r[0] for r in out)}')
    for s in ('registered-elsewhere', 'reassigned-reviewed'):
        rows = [r for r in excluded if r[2] == s]
        lines.append(f'excluded-{s}\t{len(rows)}\t{sum(r[1] - r[0] for r in rows)}')
    return '\n'.join(lines) + '\n'


def render(rows):
    head = 'start_va\tend_va\tbytes\tstate\twindow_id\tbasis\n'
    return head + ''.join(f'{a:#x}\t{b:#x}\t{b - a}\t{s}\t{i}\t{e}\n' for a, b, s, i, e in rows)


def main():
    out, excluded = build()
    files = {'inventory.tsv': render(out), 'excluded.tsv': render(excluded), 'summary.tsv': summary(out, excluded)}
    if '--check' in sys.argv:
        bad = [n for n, t in files.items() if (HERE / n).read_text() != t]
        print('stale: ' + ', '.join(bad) if bad else 'inventory files are current')
        return 1 if bad else 0
    for n, t in files.items():
        (HERE / n).write_text(t)
    print(files['summary.tsv'], end='')
    return 0


if __name__ == '__main__':
    sys.exit(main())
