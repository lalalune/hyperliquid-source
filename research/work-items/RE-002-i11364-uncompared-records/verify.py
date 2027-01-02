"""RE-002 #11364: unwind records of node #115 functions that are not compared, with their sizes.

#11364 closes only when, besides a result for every compared function, "the records of functions that are not
compared are listed with their size". This script derives that list from the node and the registry catalogue.

A function is compared when the registry catalogue (research/catalogue/byte-coverage.json, the input of
RE-002-node115-unwind-comparison/compare.py) lists a relocation-qualified window over exactly its complete FDE range;
compare.registry_windows is imported, not copied. Every other FDE of .eh_frame is listed in uncompared.tsv with:

  start, end      the FDE's pc range (VA)
  fde_bytes       16 + length of the call-frame program, as compare.record_bytes counts it
  lsda_bytes      length of its .gcc_except_table record without alignment (0: no table)
  cie             0, 1 or 2: index of the CIE the FDE uses, in .eh_frame order
  why             no-window        no catalogue window overlaps the range
                  partial          windows overlap the range, none spans it exactly
                  not-qualified    a window spans it exactly but is not relocation-qualified

  verify.py            recompute the list from the node and the current catalogue; require it equal to the
                       committed uncompared.tsv and summary.json when the catalogue digest is the pinned one,
                       otherwise report how many rows changed class (the registry grows on main)
  verify.py --write    write uncompared.tsv and summary.json from the current catalogue

The node is parsed, never executed.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BULK = ROOT / 'research/work-items/RE-002-node115-unwind-comparison'
spec = importlib.util.spec_from_file_location('unwind_bulk_compare', BULK / 'compare.py')
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
unwind = compare.unwind
CATALOGUE = ROOT / 'research/catalogue/byte-coverage.json'
COLUMNS = ('start', 'end', 'fde_bytes', 'lsda_bytes', 'cie', 'why')


def derive(target, catalogue_bytes):
    rows_in = [w for w in json.loads(catalogue_bytes)['windows'] if w.get('target', 'node115') == 'node115']
    # compare.registry_windows applied to these catalogue bytes (it reads the file on disk itself).
    windows = {}
    for w in rows_in:
        fde = target.fdes.get(w['start'])
        if w['relocation_qualified'] and fde and fde['end'] == w['end']:
            windows[w['start']] = windows.get(w['start'], False) or w['raw_equal']
    spans = sorted((w['start'], w['end'], w['relocation_qualified']) for w in rows_in)
    unwind.require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), 'catalogue windows overlap')
    cies = sorted(target.cies)
    rows = []
    starts = sorted(target.fdes)
    j = 0
    for start in starts:
        if start in windows:
            continue
        end = target.fdes[start]['end']
        # Windows that begin before this FDE ends and end after it begins; spans is sorted by start.
        while j < len(spans) and spans[j][1] <= start:
            j += 1
        k, over = j, []
        while k < len(spans) and spans[k][0] < end:
            if spans[k][1] > start:
                over.append(spans[k])
            k += 1
        exact = [s for s in over if s[0] == start and s[1] == end]
        why = 'not-qualified' if exact else 'partial' if over else 'no-window'
        unwind.require(not any(s[2] for s in exact), f'{start:#x}: exact qualified window not counted as compared')
        fde, lsda = compare.record_bytes(target, start)
        rows.append((start, end, fde, lsda, cies.index(target.fdes[start]['cie']), why))
    return rows, windows


def totals(target, rows, windows):
    out = {'all': Counter(), 'compared': Counter(), 'uncompared': Counter()}
    for start in target.fdes:
        fde, lsda = compare.record_bytes(target, start)
        for group in ('all', 'compared' if start in windows else 'uncompared'):
            out[group].update(functions=1, fde_bytes=fde, lsda_bytes=lsda, lsdas=int(bool(lsda)))
    by = {}
    for key in ('why', 'cie'):
        group = {}
        for row in rows:
            value = str(row[COLUMNS.index(key)])
            c = group.setdefault(value, Counter())
            c.update(functions=1, fde_bytes=row[2], lsda_bytes=row[3], lsdas=int(bool(row[3])),
                     code_bytes=row[1] - row[0])
        by[key] = {k: dict(v) for k, v in sorted(group.items())}
    unwind.require(out['all']['functions'] == out['compared']['functions'] + out['uncompared']['functions'], 'split')
    unwind.require(len(rows) == out['uncompared']['functions'], 'row count')
    unwind.require(sum(r[2] for r in rows) == out['uncompared']['fde_bytes'], 'fde bytes')
    unwind.require(sum(r[3] for r in rows) == out['uncompared']['lsda_bytes'], 'lsda bytes')
    return dict(groups={k: dict(v) for k, v in out.items()}, uncompared_by=by)


def render(rows):
    for s, e, f, l, c, w in rows:
        if any(ch in w for ch in '\t\n\r'):
            raise ValueError('why field contains a TSV separator')
    return '\t'.join(COLUMNS) + '\n' + ''.join(
        f'{s:x}\t{e:x}\t{f}\t{l}\t{c}\t{w}\n' for s, e, f, l, c, w in rows)


def controls(target, catalogue_bytes, rows):
    """Altered inputs that must change the list."""
    doc = json.loads(catalogue_bytes)
    results = {}
    # 1. A compared window removed from the catalogue must appear in the list.
    first = next(w for w in doc['windows'] if w['relocation_qualified'] and w['start'] in target.fdes
                 and target.fdes[w['start']]['end'] == w['end'])
    altered = dict(doc, windows=[w for w in doc['windows'] if w['start'] != first['start']])
    got, _ = derive(target, json.dumps(altered).encode())
    results['compared window removed is listed'] = any(r[0] == first['start'] for r in got)
    # 2. The same window marked not relocation-qualified must be listed as not-qualified.
    altered = dict(doc, windows=[dict(w, relocation_qualified=False) if w['start'] == first['start'] else w
                                 for w in doc['windows']])
    got, _ = derive(target, json.dumps(altered).encode())
    results['unqualified window is listed not-qualified'] = any(
        r[0] == first['start'] and r[5] == 'not-qualified' for r in got)
    # 3. A listed no-window FDE covered by a new exact qualified window must leave the list.
    lone = next(r for r in rows if r[5] == 'no-window')
    extra = dict(first, start=lone[0], end=lone[1], relocation_qualified=True)
    altered = dict(doc, windows=doc['windows'] + [extra])
    got, _ = derive(target, json.dumps(altered).encode())
    results['new exact window removes the row'] = all(r[0] != lone[0] for r in got)
    # 4. A window one byte short of an FDE must not count as compared.
    altered = dict(doc, windows=[dict(w, end=w['end'] - 1) if w['start'] == first['start'] else w
                                 for w in doc['windows']])
    got, _ = derive(target, json.dumps(altered).encode())
    results['short window is partial'] = any(r[0] == first['start'] and r[5] == 'partial' for r in got)
    # 5. A committed list with one size changed must not equal the derived list.
    text = render(rows)
    line = text.splitlines()[1].split('\t')
    line[2] = str(int(line[2]) + 4)
    results['changed size rejected'] = text.replace(text.splitlines()[1], '\t'.join(line), 1) != render(rows)
    unwind.require(all(results.values()), f'controls {results}')
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    target = unwind.load_target()
    catalogue_bytes = CATALOGUE.read_bytes()
    pin = hashlib.sha256(catalogue_bytes).hexdigest()
    rows, windows = derive(target, catalogue_bytes)
    unwind.require(windows == compare.registry_windows(target), 'same compared set as compare.py')
    summary = dict(target_sha256=unwind.SHA256, catalogue='research/catalogue/byte-coverage.json',
                   catalogue_sha256=pin, **totals(target, rows, windows))
    if args.write:
        (HERE / 'uncompared.tsv').write_text(render(rows))
        (HERE / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n')
    saved = json.loads((HERE / 'summary.json').read_text())
    committed = (HERE / 'uncompared.tsv').read_text()
    if saved['catalogue_sha256'] == pin:
        unwind.require(committed == render(rows), 'uncompared.tsv differs from the list derived now')
        unwind.require(saved == summary, 'summary.json differs')
        print(f'uncompared.tsv: {len(rows)} rows equal to the list derived from #115 and catalogue {pin[:16]}')
    else:
        old = {int(l.split('\t')[0], 16): l.split('\t')[5] for l in committed.splitlines()[1:]}
        new = {r[0]: r[5] for r in rows}
        moved = Counter(f'{old.get(s, "compared")}->{new.get(s, "compared")}' for s in old.keys() | new.keys()
                        if old.get(s) != new.get(s))
        print(f'catalogue changed since the list was written ({saved["catalogue_sha256"][:16]} -> {pin[:16]}); '
              f'{len(rows)} rows now, changes: {dict(moved)}')
    print(json.dumps(summary['groups'], indent=1))
    print(json.dumps(summary['uncompared_by'], indent=1))
    print('controls:', json.dumps(controls(target, catalogue_bytes, rows)))


if __name__ == '__main__':
    main()
