#!/usr/bin/env python3
"""RE-007 #3916: risk code windows that have no registered .eh_frame record (MIT).

Reads the committed catalogue (research/catalogue/byte-coverage.json), the registered
unwind records of RE-002-node115-unwind-data-windows (records.tsv) and the unwind
comparison results of RE-002-node115-unwind-comparison (results.tsv). Repo-relative
paths only. Writes unwind_gap.tsv next to this script with --write; --check compares it.
The catalogue is regenerated on main, so the TSV is a snapshot of one commit.
"""
import csv, json, sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = ROOT / 'research' / 'work-items'


def main():
    fdes = set(int(r['function'], 16) for r in csv.DictReader(
        open(WI / 'RE-002-node115-unwind-data-windows' / 'records.tsv'), delimiter='\t'))
    rows = list(csv.reader(open(WI / 'RE-002-node115-unwind-comparison' / 'results.tsv'), delimiter='\t'))
    result = {int(r[0], 16): r[1] for r in rows[1:]}
    cov = json.load(open(ROOT / 'research' / 'catalogue' / 'byte-coverage.json'))
    out, have = [], Counter()
    for w in sorted(cov['windows'], key=lambda w: w['start']):
        if w['component'] != 'risk' or not w['relocation_qualified']:
            continue
        kind = 'dependency' if w.get('dependency') else 'first-party'
        if w['start'] in fdes:
            have[kind] += 1
            continue
        out.append((hex(w['start']), w['bytes'], kind, result.get(w['start'], 'not-compared'), w['id']))
    text = 'start\tbytes\tkind\tunwind_comparison\tid\n' + ''.join('\t'.join(map(str, r)) + '\n' for r in out)
    print('risk relocation-qualified windows with a registered FDE:', dict(have))
    print('without one:', len(out), 'windows,', sum(r[1] for r in out), 'bytes')
    print('  by kind:', dict(Counter(r[2] for r in out)))
    print('  by unwind comparison result:', dict(Counter(r[3] for r in out)))
    path = HERE / 'unwind_gap.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(text, encoding="utf-8")
    elif sys.argv[1:] == ['--check'] and path.read_text(encoding="utf-8") != text:
        sys.exit('unwind_gap.tsv differs from this catalogue (it is a snapshot; see offline.log)')
    print('PASS')


if __name__ == '__main__':
    main()
