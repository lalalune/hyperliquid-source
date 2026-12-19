"""risk-lead owner moves (issue 3916): print the evidence for each risk row of moved-windows.tsv that this script covers.

Run from the repository root: python3 research/work-items/RE-001-node115-function-owners/risk_moves.py
"""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
MOVES = {
    0x1910830: ('RE-008-alt-exchange-book-records/census.json', 'windows', 'symbol', 'RateCurve'),
    0x3098940: ('RE-008-alt-exchange-book-records/census.json', 'windows', 'symbol', 'RateCurve'),
    0x4b3ae10: ('RE-008-alt-exchange-book-records/census.json', 'windows', 'symbol', 'RateCurve'),
    0x274e320: ('RE-001-node115-p11-newtype-rmp-shims/comparison.json', 'records', 'name', 'AbstractionReturns'),
    0x446b580: ('RE-001-node115-p11-newtype-rmp-shims/comparison.json', 'records', 'name', 'AbstractionReturns'),
    0x5aeb640: ('RE-001-node115-p11-newtype-rmp-shims/comparison.json', 'records', 'name', 'AbstractionReturns'),
}


def main():
    with (HERE / 'type-owners.tsv').open() as fh:
        owners = {r['type']: r for r in csv.DictReader(fh, delimiter='\t')}
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='\t')}
    for t in sorted({m[3] for m in MOVES.values()}):
        r = owners[t]
        print(f'type-owners {t}: {r["owner"]} ({r["basis"]})')
    for start, (path, key, field, t) in sorted(MOVES.items()):
        doc = json.loads((ROOT / 'research/work-items' / path).read_text())
        rec = [w for w in doc[key] if w['start'] == start]
        assert len(rec) == 1, hex(start)
        name = rec[0][field]
        lit = rec[0].get('checked_literals')
        row = moved[start]
        ok = f'::{t} ' in name or f'::{t}>' in name or f'exch::{t} ' in name
        print(f'{start:#x} {row["old_component"]}->{row["new_component"]} names {t}: {ok}'
              + (f' checked_literals={lit}' if lit is not None else '') + f' | {name[-150:]}')
        assert ok and owners[t]['owner'] == 'component:' + row['new_component']


if __name__ == '__main__':
    main()
