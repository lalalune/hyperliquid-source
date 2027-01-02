#!/usr/bin/env python3
"""RE-004 #3913 / #11364: unwind records of the compared fees windows that the bulk comparison has not built.

  unwind.py --plan      list the fees windows without a bulk result and the Cargo harnesses of their packets
  unwind.py --build     build those harnesses with the bulk tool's release build and ledger (work/fees-unwind)
  unwind.py --objects NAME DIR   add the objects below DIR (a packet's own build) to the ledger
  unwind.py --report    write results.tsv and summary.json from the ledger
  unwind.py --new ...  with --build/--objects/--report: only windows without a results.tsv row or with a not-bound row
  unwind.py --check     recheck results.tsv against the node, the registry and the bulk results (no compiler)

The window set is the A rows (registered, compared) of the fees function inventory. The bulk comparison is
research/work-items/RE-002-node115-unwind-comparison; its compare.py binds a compiled function to a window by
the registry rule (complete code equal outside relocation fields) and compares the FDE, CIE, personality and
LSDA with tools/unwind_compare_115.py. This script only chooses harnesses and reports the fees rows. The node
is parsed, never executed, and no compiled harness is run.
"""
import argparse, csv, glob, importlib.util, json, os, sys
from pathlib import Path

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BULK = ROOT / 'research/work-items/RE-002-node115-unwind-comparison'
INVENTORY = ROOT / 'research/work-items/RE-004-node115-fees-function-inventory/inventory.tsv'
spec = importlib.util.spec_from_file_location('bulk_compare', BULK / 'compare.py')
bulk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bulk)
bulk.WORK = Path(os.environ.get('FEES_UNWIND_WORK', ROOT / 'work/fees-unwind'))
unwind = bulk.unwind


def fees_windows():
    return [int(r['start_va'], 16) for r in csv.DictReader(INVENTORY.open(), delimiter='\t') if r['set'] == 'A']


def bulk_results():
    return {int(r['start'], 16): r['result'] for r in csv.DictReader((BULK / 'results.tsv').open(), delimiter='\t')}


def evidence_of():
    out = {}
    for path in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        data = json.load(open(path), object_pairs_hook=_strict_object_pairs_264_2334)
        for w in (data if isinstance(data, list) else data.get('windows', [])):
            if w.get('target', 'node115') != 'node115':
                continue
            paths = [w.get('evidence') or '', (w.get('source') or {}).get('path') or '']
            out.setdefault(w['start'], set()).update(p for p in paths if p)
    return out


def harnesses(paths):
    """Top-level Cargo.toml directories of the packets named by the evidence paths."""
    out = set()
    for p in paths:
        parts = Path(p).parts
        if len(parts) < 3 or parts[:2] != ('research', 'work-items'):
            continue
        packet = ROOT.joinpath(*parts[:3])
        tomls = sorted(Path(t).parent for t in glob.glob(str(packet / '**/Cargo.toml'), recursive=True))
        tops = [t for t in tomls if not any(o != t and o in t.parents for o in tomls)]
        out.update(tops)
    return out


def result_rows():
    return list(csv.DictReader((HERE / 'results.tsv').open(), delimiter='\t'))


def plan(new=False):
    done, ev = bulk_results(), evidence_of()
    todo = [s for s in fees_windows() if s not in done]
    if new:  # windows without a row, and earlier not-bound rows, which a later build may bind
        have = {int(r['start'], 16) for r in result_rows() if r['result'] != 'not-bound'}
        todo = [s for s in todo if s not in have]
    crates = {}
    for s in todo:
        for h in harnesses(ev.get(s, ())):
            crates.setdefault(h, []).append(s)
    return todo, crates


def main():
    ap = argparse.ArgumentParser()
    for flag in ('--plan', '--build', '--report', '--check', '--new'):
        ap.add_argument(flag, action='store_true')
    ap.add_argument('--objects', nargs=2, metavar=('NAME', 'DIR'))
    ap.add_argument('--jobs', type=int, default=int(os.environ.get('CARGO_BUILD_JOBS', '3')))
    a = ap.parse_args()
    todo, crates = plan(a.new)
    if a.plan:
        print(f'fees windows {len(fees_windows())}, without a bulk result {len(todo)}, harnesses {len(crates)}')
        for h, starts in sorted(crates.items()):
            print(h.relative_to(ROOT), ' '.join(f'{s:x}' for s in starts))
    target = None
    if a.build or a.report or a.objects:
        target = unwind.load_target()
        ledger = bulk.Ledger(target, bulk.WORK / 'ledger.pickle')
    if a.build:
        for h in sorted(crates):
            if str(h.relative_to(ROOT)) in {x['name'] for x in ledger.harnesses}:
                continue
            r = bulk.build(ledger, h, a.jobs)
            ledger.save()
            print(h.relative_to(ROOT), {k: r[k] for k in ('functions', 'bound', 'new_windows', 'new_equal')}, flush=True)
    if a.objects:
        r = ledger.add_objects(a.objects[0], list(bulk.objects(Path(a.objects[1]))))
        ledger.save()
        print(a.objects[0], {k: r[k] for k in ('functions', 'bound', 'new_windows', 'new_equal')}, flush=True)
    if a.report:
        rows, counts = [], {}
        if a.new:
            keep = set(plan()[0])
            retry = set(todo)
            for r in result_rows():
                if int(r['start'], 16) in keep and int(r['start'], 16) not in retry:
                    rows.append((r['start'], int(r['bytes']), r['result'], r['harness']))
        for s in todo:
            seen = ledger.rows.get(s, {})
            verdicts = sorted({v[0] for v in seen.values()})
            result = 'equal' if 'equal' in verdicts else 'padding' if 'padding' in verdicts else (verdicts[0] if verdicts else 'not-bound')
            size = target.fdes[s]['end'] - s
            rows.append((f'{s:x}', size, result, ';'.join(sorted({ledger.harnesses[v[1]]['name'] for v in seen.values()}))))
        rows.sort(key=lambda r: int(r[0], 16))
        for r in rows:
            c = counts.setdefault(r[2], [0, 0]); c[0] += 1; c[1] += r[1]
        with (HERE / 'results.tsv').open('w') as f:
            f.write('start\tbytes\tresult\tharness\n')
            for r in rows:
                f.write('\t'.join(map(str, r)) + '\n')
        b = bulk_results(); prior = {}
        for s in fees_windows():
            if s in b:
                c = prior.setdefault(b[s], [0, 0]); c[0] += 1; c[1] += target.fdes[s]['end'] - s
        summary = dict(fees_windows=len(fees_windows()), bulk=prior, without_bulk=len(rows), new=counts,
                       harnesses=[{k: x[k] for k in ('name', 'functions', 'bound')} for x in ledger.harnesses])
        (HERE / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + '\n')
        print(json.dumps(summary, sort_keys=True))
    if a.check:
        target = unwind.load_target()
        ok = True
        rows = list(csv.DictReader((HERE / 'results.tsv').open(), delimiter='\t'))
        b = bulk_results()
        for r in rows:
            s = int(r['start'], 16)
            ok &= s in target.fdes and target.fdes[s]['end'] - s == int(r['bytes'])
        drift = sum(int(r['start'], 16) not in set(fees_windows()) or int(r['start'], 16) in b for r in rows)
        print('check', 'ok' if ok else 'FAILED', len(rows), 'rows no longer outside the bulk set or fees set A:', drift)
        sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
