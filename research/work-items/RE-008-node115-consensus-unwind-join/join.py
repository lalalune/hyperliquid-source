#!/usr/bin/env python3
"""RE-008 #3926 / #11364: join every registered first-party consensus code window to the existing unwind verdicts.

Inputs (repository files only): research/byte-windows/*.json (node115 windows, component consensus, no dependency tag),
RE-002-node115-unwind-comparison/results.tsv and open.tsv, RE-002-i11364-build-variants/results.tsv. A window's verdict
is the build-variants verdict when the bulk one is not 'equal', else the bulk one. A window with no verdict gets the
open.tsv reason of its packet (not-built, build-failed, ...) or 'not-in-bulk' (registered after the bulk snapshot).
No verdict is computed here; this only joins addresses.

Usage: python3 join.py [--write]   (--write rewrites join.tsv; without it the script reports how many rows differ from join.tsv)
"""
import collections, csv, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
BULK = ROOT / 'research/work-items/RE-002-node115-unwind-comparison'
VARIANTS = ROOT / 'research/work-items/RE-002-i11364-build-variants'
csv.field_size_limit(1 << 30)


def rows(path):
    with open(path, newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def main():
    verdict, origin = {}, {}
    for r in rows(BULK / 'results.tsv'):
        verdict[int(r['start'], 16)] = r['result']; origin[int(r['start'], 16)] = 'bulk'
    for r in rows(VARIANTS / 'results.tsv'):
        a = int(r['start'], 16)
        if verdict.get(a) != 'equal':
            verdict[a] = r['result']; origin[a] = 'build-variants'
    reason = {}
    for r in rows(BULK / 'open.tsv'):
        for s in r['starts'].split():
            reason[int(s, 16)] = (r['reason'], r['packet'])
    out = []
    for f in sorted((ROOT / 'research/byte-windows').glob('*.json')):
        for w in json.loads(f.read_text()).get('windows', []):
            if w.get('target') != 'node115' or w.get('component') != 'consensus' or w.get('dependency'):
                continue
            a = w['start']
            src = str(Path(w.get('source', {}).get('path', '')).parent.name)
            if a in verdict:
                state, by = verdict[a], origin[a]
            elif a in reason:
                state, by = reason[a][0], 'open.tsv:' + reason[a][1]
            else:
                state, by = 'not-in-bulk', '-'
            out.append((a, w['end'] - a, state, by, src, w['id']))
    out.sort()
    lines = ['start\tsize\tunwind\tbasis\tsource_packet\tid'] + ['%x\t%d\t%s\t%s\t%s\t%s' % r for r in out]
    text = '\n'.join(lines) + '\n'
    count, size = collections.Counter(), collections.Counter()
    for r in out:
        count[r[2]] += 1; size[r[2]] += r[1]
    print('consensus first-party windows', len(out), 'bytes', sum(r[1] for r in out))
    for k in sorted(count, key=lambda k: -size[k]):
        print('%-16s %4d windows %7d bytes' % (k, count[k], size[k]))
    packets = collections.Counter()
    for r in out:
        if r[2] != 'equal':
            packets[r[4]] += r[1]
    print('largest source packets without an equal unwind verdict:')
    for p, b in packets.most_common(15):
        print('  %7d %s' % (b, p))
    if '--write' in sys.argv[1:]:
        (PACKET / 'join.tsv').write_text(text)
    else:
        old = set((PACKET / 'join.tsv').read_text().splitlines())
        new = set(lines)
        print('rows changed since join.tsv: %d removed, %d added' % (len(old - new), len(new - old)))


if __name__ == '__main__':
    main()
