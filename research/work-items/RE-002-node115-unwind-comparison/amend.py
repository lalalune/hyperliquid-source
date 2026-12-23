#!/usr/bin/env python3
"""Add the objects of one more build to the committed tables, for windows that are not yet equal.

  amend.py NAME TARGET_DIR

compare.py --report rewrites every table from the whole ledger, which is spread over the hosts that built the
harnesses, and from the current registry. A rebuild that only corrects some windows does not need either. This
reads the ELF objects below TARGET_DIR (a cargo target folder, kept after the build) with the binding rule of
compare.py, and replaces a committed row only if the new build has a better result for that window: 'equal' for any
row that is not, 'padding' for a row that is neither. The build is added to harnesses.tsv as NAME, its symbols to
symbols.tsv. summary.json changes by the difference those rows make, prior.tsv in their result_here column, so
compare.py --check holds afterwards. Windows that have no committed row are counted and left out, since open.tsv
would change too.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import compare as C  # noqa: E402

RANK = {'equal': 0, 'padding': 1}


def table(path):
    lines = path.read_text().splitlines()
    return lines[0], [line.split('\t') for line in lines[1:]]


def write(path, head, rows):
    path.write_text('\n'.join([head] + ['\t'.join(r) for r in rows]) + '\n')


def add(saved, live, sign):
    for group, fields in live['groups'].items():
        for field, value in fields.items():
            saved['groups'].setdefault(group, {})
            saved['groups'][group][field] = saved['groups'][group].get(field, 0) + sign * value
    for cause, fields in live['results'].items():
        saved['results'].setdefault(cause, {})
        for field, value in fields.items():
            saved['results'][cause][field] = saved['results'][cause].get(field, 0) + sign * value


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('name')
    ap.add_argument('folder', type=Path)
    args = ap.parse_args()
    target = C.unwind.load_target()
    with tempfile.TemporaryDirectory() as tmp:
        ledger = C.Ledger(target, Path(tmp) / 'ledger.pickle')
        built = ledger.add_objects(args.name, list(C.objects(args.folder)))
    head, results = table(HERE / 'results.tsv')
    rows = {int(r[0], 16): r for r in results}
    symbol_rows = [line.split('\t') for line in (HERE / 'symbols.tsv').read_text().splitlines()]
    symbols = {name: int(number) for number, name in symbol_rows}
    harness_head, harnesses = table(HERE / 'harnesses.tsv')
    number = len(harnesses)
    changed, outside = [], 0
    for start, row in sorted(ledger.rows.items()):
        if start not in rows:
            outside += start in ledger.windows
            continue
        old = rows[start]
        best = C.verdict(row)
        if RANK.get(best, 2) >= RANK.get(old[1], 2):
            continue
        ident, (why, _, symbol, literal) = next((k, v) for k, v in row.items() if v[0] == best)
        if symbol not in symbols:
            symbols[symbol] = len(symbols)
            symbol_rows.append([str(symbols[symbol]), symbol])
        new = [old[0], best, ident, str(int(old[3]) + len(row.keys() - {old[2]})), str(literal), str(number),
               str(symbols[symbol])]
        changed.append((start, old, new))
        rows[start] = new
    if not changed:
        print(json.dumps(dict(built=built, changed=0, outside=outside)))
        return 1
    windows = C.registry_windows(target)
    saved = json.loads((HERE / 'summary.json').read_text())
    as_row = lambda r: (r[1], int(r[3]), int(r[4]))  # noqa: E731
    add(saved, C.summarise(target, {s: as_row(o) for s, o, _ in changed}, windows), -1)
    add(saved, C.summarise(target, {s: as_row(n) for s, _, n in changed}, windows), +1)
    saved['results'] = {k: v for k, v in sorted(saved['results'].items()) if v.get('windows')}
    prior_head, prior = table(HERE / 'prior.tsv')
    for p in prior:
        if int(p[0], 16) in rows and p[2] != '-':
            p[2] = rows[int(p[0], 16)][1]
    saved['prior']['result_here'] = dict(Counter(p[2] for p in prior if p[2] != '-'))
    harnesses.append([str(number), args.name, str(built['functions']), str(built['bound']), '0', str(len(changed)),
                      'amend.py: rows of committed windows only'])
    write(HERE / 'results.tsv', head, [rows[s] for s in sorted(rows)])
    (HERE / 'symbols.tsv').write_text(''.join(f'{n}\t{s}\n' for n, s in symbol_rows))
    write(HERE / 'harnesses.tsv', harness_head, harnesses)
    write(HERE / 'prior.tsv', prior_head, prior)
    (HERE / 'summary.json').write_text(json.dumps(saved, indent=1) + '\n')
    for start, old, new in changed:
        print(f'{start:#x}\t{old[1]} -> {new[1]}\t{new[2]}\t{new[6]}')
    print(json.dumps(dict(built=built, changed=len(changed), outside=outside)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
