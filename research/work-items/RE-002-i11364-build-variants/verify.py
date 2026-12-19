"""RE-002 #11364: unwind records of `other-build` windows, compiled with the build settings of their own packet.

The bulk comparison (RE-002-node115-unwind-comparison/compare.py --build) compiles each harness crate once with
its own Cargo profile. Packets whose functions need several codegen-unit counts, features or a fixed checkout path
are left `other-build` in its open.tsv. This script runs the build that such a packet itself documents (builds.json:
the packet's own script, its variants and its fixed path), reads every object of every variant with the reader and
binding rule of compare.py, and records the unwind verdict of each compared window that the bulk results lack.

  verify.py                     recheck results.tsv against the node and the registry (no compiler)
  verify.py --build PACKET...   run the packet's documented build into work/build-variants/<packet>, then read it
  verify.py --ingest PACKET DIR read the variant folders below DIR (an earlier run of the same build)
  verify.py --report            write results.tsv, records.jsonl and summary.json from the ledger

A window is bound to a compiled function when its code is equal outside relocation fields (compare.py's rule);
its verdict is the best one any bound compiled record reaches. The node is parsed, never executed, and no compiled
harness is run.
"""
import argparse
from collections import Counter, defaultdict
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BULK = ROOT / 'research/work-items/RE-002-node115-unwind-comparison'
spec = importlib.util.spec_from_file_location('unwind_bulk_compare', BULK / 'compare.py')
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
unwind = compare.unwind
WORK = ROOT / 'work/build-variants'
TRIPLE = compare.TRIPLE
RANK = ('equal', 'padding')


def bulk_results():
    out = {}
    for line in (BULK / 'results.tsv').read_text().splitlines()[1:]:
        start, result = line.split('\t')[:2]
        out[int(start, 16)] = result
    return out


def owners():
    """Window start -> packet of its registry source (several packets may register the same start)."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    out = {}
    for w in byte_progress.load_registry(ROOT)['windows']:
        path = w.get('source', {}).get('path', '')
        if path.startswith('research/work-items/'):
            out.setdefault(w['start'], path.split('/')[2])
    return out


def open_packets():
    """packet -> (reason, starts) from the bulk open.tsv."""
    out = {}
    for line in (BULK / 'open.tsv').read_text().splitlines()[1:]:
        packet, reason, _, _, _, starts = line.split('\t')
        out[packet] = (reason, [int(s, 16) for s in starts.split()])
    return out


def variant_folders(out):
    """Each variant is one target directory below out; its objects are below its target triple if present."""
    for folder in sorted(p for p in out.iterdir() if p.is_dir()):
        objects = folder / TRIPLE if (folder / TRIPLE).is_dir() else folder
        if any(objects.rglob('*.o')):
            yield folder.name, objects


def ingest(ledger, packet, out):
    # Ledger.note keeps the compiled record only for results outside compare.SAME; here padding is kept as well,
    # so that check() can show that only the end-of-object padding differs.
    same, compare.SAME = compare.SAME, ('equal',)
    try:
        for name, folder in variant_folders(out):
            began = time.time()
            row = ledger.add_objects(f'{packet}@{name}', list(compare.objects(folder)), '', time.time() - began)
            print(json.dumps(row), flush=True)
    finally:
        compare.SAME = same
    ledger.save()


def build(ledger, packet, plan):
    out = WORK / packet
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    command = [word.replace('{out}', str(out)) for word in plan['command']]
    began = time.time()
    run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    (WORK / f'{packet}.log').write_text(run.stdout + run.stderr)
    print(packet, 'exit', run.returncode, f'{time.time() - began:.0f}s', flush=True)
    unwind.require(run.returncode == 0 or plan.get('check_may_fail'), f'{packet}: build failed')
    ingest(ledger, packet, out)
    shutil.rmtree(out)


def report(ledger, target):
    """Windows the bulk results lack, or where a variant build reaches a better verdict than the bulk run."""
    bulk, packets = bulk_results(), open_packets()
    owner = {**owners(), **{s: p for p, (_, starts) in packets.items() for s in starts}}
    names = [h['name'] for h in ledger.harnesses]
    rows, records = ['start\tpacket\tbulk\tresult\trecord\tseen\tliteral\tbuild\tsymbol'], []
    totals = defaultdict(Counter)
    for start, row in sorted(ledger.rows.items()):
        if start not in ledger.windows:
            continue
        result = compare.verdict(row)
        before = bulk.get(start, '-')
        better = result in RANK and (before not in RANK or RANK.index(result) < RANK.index(before))
        if before != '-' and not better:
            continue
        ident, (_, harness, symbol, literal) = next((k, v) for k, v in row.items() if v[0] == result)
        packet = owner.get(start, '-')
        rows.append(f'{start:x}\t{packet}\t{before}\t{result}\t{ident}\t{len(row)}\t{literal}\t{names[harness]}\t'
                    f'{symbol}')
        fde, lsda = compare.record_bytes(target, start)
        group = 'open' if before == '-' else 'improved'
        totals[f'{group}.{result}'].update(windows=1, fde_bytes=fde, lsda_bytes=lsda,
                                           under_8_literal_bytes=int(literal < compare.WEAK))
        if result != 'equal':
            records.append(dict(start=f'{start:x}', result=result, record=ident, harness=names[harness],
                                symbol=symbol, **compiled_record(ledger, start, ident)))
    (HERE / 'results.tsv').write_text('\n'.join(rows) + '\n')
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in records))
    coverage = {}
    for packet, (reason, starts) in packets.items():
        done = sum(1 for s in starts if s in ledger.rows)
        if done or any(h['name'].startswith(packet + '@') for h in ledger.harnesses):
            coverage[packet] = dict(reason=reason, windows=len(starts), with_result=done,
                                    equal=sum(1 for s in starts if s in ledger.rows
                                              and compare.verdict(ledger.rows[s]) == 'equal'))
    builds = [dict(name=h['name'], functions=h['functions'], bound=h['bound'], new_windows=h['new_windows'],
                   new_equal=h['new_equal']) for h in ledger.harnesses]
    out = dict(target_sha256=unwind.SHA256, rustc='1.95.0 (59807616e 2026-04-14)',
               totals={k: dict(v) for k, v in sorted(totals.items())}, packets=coverage, builds=builds)
    (HERE / 'summary.json').write_text(json.dumps(out, indent=1) + '\n')
    return out


def compiled_record(ledger, start, ident):
    """The compiled record of a disagreement, as compare.Ledger.note kept it."""
    path = ledger.path.with_suffix('.disagreements')
    for line in path.read_text().splitlines() if path.exists() else ():
        row = json.loads(line)
        if row['start'] == f'{start:x}' and row['record'] == ident:
            return {k: row[k] for k in ('cfa', 'lsda', 'sites') if k in row}
    return {}


def check(target, rows=None, records=None):
    """Recheck every committed verdict that can be decided from the node alone."""
    windows, bulk = compare.registry_windows(target), bulk_results()
    if rows is None:
        rows = [line.split('\t') for line in (HERE / 'results.tsv').read_text().splitlines()[1:]]
    if records is None:
        records = [json.loads(line) for line in (HERE / 'records.jsonl').read_text().splitlines()]
    kept = {r['start']: r for r in records}
    totals, dropped = defaultdict(Counter), 0
    for start, packet, before, result, ident, seen, literal, build, symbol in rows:
        va = int(start, 16)
        if va not in windows:
            dropped += 1
            continue
        frame = target.frame(va)
        unwind.require((compare.digest(frame) == ident) == (result == 'equal'), f'{start}: verdict {result}')
        unwind.require(bulk.get(va, '-') == before, f'{start}: bulk result changed')
        if result == 'padding':
            cfa = bytes.fromhex(kept[start]['cfa'])
            unwind.require(cfa != frame['cfa'] and unwind.trimmed(cfa) == unwind.trimmed(frame['cfa']),
                           f'{start}: padding')
        elif result != 'equal':
            unwind.require(start in kept, f'{start}: compiled record kept')
        fde, lsda = compare.record_bytes(target, va)
        totals[f'{"open" if before == "-" else "improved"}.{result}'].update(
            windows=1, fde_bytes=fde, lsda_bytes=lsda, under_8_literal_bytes=int(int(literal) < compare.WEAK))
    saved = json.loads((HERE / 'summary.json').read_text())
    unwind.require({k: dict(v) for k, v in sorted(totals.items())} == saved['totals'], 'totals')
    return len(rows), dropped, saved['totals']


def controls(target):
    """Mutated inputs that check() must reject."""
    rows = [line.split('\t') for line in (HERE / 'results.tsv').read_text().splitlines()[1:]]
    records = [json.loads(line) for line in (HERE / 'records.jsonl').read_text().splitlines()]
    equal = next(i for i, r in enumerate(rows) if r[3] == 'equal')
    other = next((i for i, r in enumerate(rows) if r[3] != 'equal'), None)
    padded = next((i for i, r in enumerate(rows) if r[3] == 'padding'), None)
    cases = []
    bad = [list(r) for r in rows]
    bad[equal][4] = ('0' if bad[equal][4][0] != '0' else '1') + bad[equal][4][1:]
    cases.append(('equal record digest altered', bad, records))
    bad = [list(r) for r in rows]
    bad[equal][3] = 'padding'
    cases.append(('equal window relabelled padding', bad, records))
    bad = [list(r) for r in rows]
    bad[equal][2] = 'call-site-ranges'
    cases.append(('bulk result invented', bad, records))
    bad = [list(r) for r in rows]
    del bad[equal]
    cases.append(('one equal window dropped', bad, records))
    if other is not None:
        bad = [list(r) for r in rows]
        bad[other][4] = compare.digest(target.frame(int(bad[other][0], 16)))
        cases.append(('differing window claimed equal', bad, records))
    if padded is not None:
        start = rows[padded][0]
        changed = [dict(r, cfa=r['cfa'][:-2] + ('00' if r['cfa'][-2:] != '00' else '01')) if r['start'] == start
                   else r for r in records]
        cases.append(('padding record changed in its program', rows, changed))
    out = []
    for name, case_rows, case_records in cases:
        try:
            check(target, case_rows, case_records)
            out.append((name, 'ACCEPTED'))
        except (SystemExit, Exception):
            out.append((name, 'rejected'))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', nargs='+', metavar='PACKET')
    ap.add_argument('--ingest', nargs=2, metavar=('PACKET', 'DIR'))
    ap.add_argument('--report', action='store_true')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.build or args.ingest or args.report:
        plans = json.loads((HERE / 'builds.json').read_text())
        ledger = compare.Ledger(target, WORK / 'ledger.pickle')
        for packet in args.build or ():
            build(ledger, packet, plans[packet])
        if args.ingest:
            ingest(ledger, args.ingest[0], Path(args.ingest[1]))
        if args.report:
            print(json.dumps(report(ledger, target)['totals'], indent=1))
    rows, dropped, totals = check(target)
    print(f'{rows} windows rechecked against #115, {dropped} no longer registered as compared')
    print(json.dumps(totals, indent=1))
    results = controls(target)
    for name, outcome in results:
        print(f'control: {name}: {outcome}')
    unwind.require(all(outcome == 'rejected' for _, outcome in results), 'a negative control was accepted')


if __name__ == '__main__':
    main()
