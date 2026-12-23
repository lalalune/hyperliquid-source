"""List the unregistered rows of targets.tsv, largest first (issue #3926).

Columns: target, size, how reached, consensus inventory class, RE-001 owner and class, counted callers, compared callers.
Usage: python3 unregistered.py
"""
import csv
from pathlib import Path

rows = [r for r in csv.DictReader((Path(__file__).resolve().parent / 'targets.tsv').open(), delimiter='\t')
        if r['class'] == 'unregistered']
rows.sort(key=lambda r: (-int(r['size']), r['target_va']))
print(len(rows), sum(int(r['size']) for r in rows), 'with a compared caller:', sum(1 for r in rows if int(r['compared_callers'])))
for r in rows:
    print(r['target_va'], r['size'], r['how'], r['inventory_set'] or '-', r['owners_owner'] or '-', r['owners_class'] or '-',
          r['counted_callers'], r['compared_callers'])
