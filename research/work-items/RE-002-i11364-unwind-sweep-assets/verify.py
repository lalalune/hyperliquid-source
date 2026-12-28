#!/usr/bin/env python3
"""RE-002 #11364 / #3908: unwind sweep restricted to node #115 windows registered to component assets.

Reuses the build and binding machinery of RE-002-i11364-unwind-sweep-w1/verify.py (which uses the reader
and relocation-qualified code binding of RE-002-node115-unwind-comparison/compare.py). Only packets that
own a assets window with no equal unwind verdict in any committed ledger are compiled, and only assets
windows are reported. A compiled function is bound to a #115 window only when its code equals the window
outside relocation fields; its .eh_frame record and LSDA are then compared with the #115 record.

  verify.py                            recheck results.tsv against #115 (offline, no compiler)
  verify.py --open                     list open assets windows per owning packet
  verify.py --rustc-open --cargo-open  compile standalone .rs probes and Cargo harnesses of open assets packets
  verify.py --report                   write results.tsv, records.jsonl, harnesses.tsv, summary.json
  verify.py --ingest-objects NAME DIR  add the objects a packet replay script built (bespoke flags) to the ledger

Build output goes to UNWIND_SWEEP_WORK (default work/unwind-sweep-assets). The captured #115 binary is
parsed statically, never executed. Compiled harnesses are never linked or run.
"""
import argparse
from collections import Counter, defaultdict
import importlib.util
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
W1 = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-w1'
spec = importlib.util.spec_from_file_location('unwind_sweep_w1_base', W1 / 'verify.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
compare, unwind = base.compare, base.unwind
base.WORK = Path(os.environ.get('UNWIND_SWEEP_WORK', ROOT / 'work/unwind-sweep-assets'))
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import unwind_registry  # noqa: E402

RANK = ('equal', 'padding', 'call-site-ranges', 'cfa-and-table')
THIN = ' [thinlto cgu16]'


def assets_starts():
    return {w['start'] for w in byte_progress.load_registry(ROOT)['windows']
            if w.get('target', 'node115') == 'node115' and w.get('component') == 'assets' and not w.get('dependency')}


def committed_prior(target):
    """Best verdict per window over every committed ledger except this packet."""
    mine = str(HERE.relative_to(ROOT))
    return {va: rec['result'] for va, rec in unwind_registry.import_ledgers(target, ROOT).items()
            if not rec.get('evidence', '').startswith(mine)}


def upstream_owners(owners):
    """Point re-placed and copied assets windows at the packet that compiled their body.

    Exact-copy windows name their source window in the label; they take that window's packet.
    """
    out = dict(owners)
    copy = re.compile(r'(?:copy of|body as) node115-[A-Za-z0-9_-]+? [(]0x([0-9a-f]+)[)]')
    for w in byte_progress.load_registry(ROOT)['windows']:
        if w.get('component') != 'assets' or 'exact-copy-registration' not in w.get('source', {}).get('path', ''):
            continue
        m = copy.search(w.get('label', ''))
        if m and int(m[1], 16) in out:
            out[w['start']] = out[int(m[1], 16)]
    return out


def install_filter(assets):
    def discover(ledger, prior, owners):
        counts = Counter()
        for start in ledger.windows:
            if start not in assets or prior.get(start) == 'equal':
                continue
            row = ledger.rows.get(start)
            if row and compare.verdict(row) == 'equal':
                continue
            counts[owners.get(start, '-')] += 1
        return counts
    base.discover_open_packets = discover


def compile_thinlto(path, folder):
    """One standalone file with the ThinLTO replay options many assets packets use (16 CGUs, saved temporaries)."""
    source = path.read_text(errors='replace', encoding="utf-8")
    kind = 'bin' if re.search(r'^\s*(pub )?fn main\(', source, re.M) else 'lib'
    run = None
    for edition in ('2021', '2024'):
        command = ['nice', 'rustc', '+1.95.0', '-O', f'--edition={edition}', '-Coverflow-checks=yes', '-Clto=thin',
                   '-Ccodegen-units=16', '-Csave-temps', '-Clinker=true', '--cap-lints=allow', f'--crate-type={kind}',
                   '--crate-name=probe', '--out-dir', str(folder), str(path)]
        try:
            run = subprocess.run(command, capture_output=True, text=True, timeout=600, cwd=ROOT)
        except subprocess.TimeoutExpired:
            return [], 'timeout'
        if not run.returncode:
            break
    objects = [p.read_bytes() for p in sorted(Path(folder).glob('probe.*.rcgu.o'))]
    note = '' if not run.returncode else next((l for l in run.stderr.splitlines() if l.startswith('error')), 'failed')
    return objects, note.replace(str(ROOT) + '/', '')[:160]


def run_thinlto_open(ledger, prior, owners):
    """Second pass over the standalone files of open packets with ThinLTO options (harness name suffix THIN)."""
    done = {h['name'] for h in ledger.harnesses}
    counts = base.discover_open_packets(ledger, prior, owners)
    files = []
    for pkt, _ in counts.most_common():
        d = ROOT / 'research/work-items' / pkt
        if pkt == '-' or not d.is_dir():
            continue
        cargo = [str(c.parent) for c in d.rglob('Cargo.toml')]
        for rs in sorted(d.rglob('*.rs')):
            name = str(rs.relative_to(ROOT)) + THIN
            if not any(str(rs).startswith(c + '/') for c in cargo) and name not in done:
                files.append((rs, name))
    print(f'thinlto-open: {len(files)} standalone .rs files', flush=True)
    base.WORK.mkdir(parents=True, exist_ok=True)
    for rs, name in files:
        with tempfile.TemporaryDirectory(dir=base.WORK) as folder:
            objects, note = compile_thinlto(rs, folder)
        row = ledger.add_objects(name, objects, note)
        if row['new_windows']:
            print(f'  {name}: bound {row["bound"]}, new {row["new_windows"]}, new equal {row["new_equal"]}', flush=True)
    ledger.save()


def ingest_objects(ledger, name, folders):
    """Add objects built by a packet's own replay script (bespoke flags the generic passes lack)."""
    if name in {h['name'] for h in ledger.harnesses}:
        print(f'ingest: {name} already in the ledger', flush=True)
        return
    blobs = [p.read_bytes() for d in folders for p in sorted(Path(d).rglob('*.o'))]
    # Only ELF64 little-endian x86-64 relocatable objects (e_type 1, e_machine 62); skip bitcode and others.
    objects = [b for b in blobs if b[:6] == b'\x7fELF\x02\x01' and b[16:20] == b'\x01\x00\x3e\x00']
    if len(objects) != len(blobs):
        print(f'ingest: skipped {len(blobs) - len(objects)} files that are not x86-64 relocatable objects', flush=True)
    same, compare.SAME = compare.SAME, ('equal',)
    try:
        row = ledger.add_objects(name, objects, '' if objects else 'no objects')
    finally:
        compare.SAME = same
    ledger.save()
    print(f'ingest: {name}: {len(objects)} objects, fn={row["functions"]} bound={row["bound"]} '
          f'+win={row["new_windows"]} +eq={row["new_equal"]}', flush=True)


def report(ledger, target, prior, owners, assets):
    names = [h['name'] for h in ledger.harnesses]
    rows = ['start\tpacket\tprior\tresult\trecord\tseen\tliteral\tbuild\tsymbol']
    records, totals = [], defaultdict(Counter)
    for start, row in sorted(ledger.rows.items()):
        if start not in ledger.windows or start not in assets:
            continue
        result = compare.verdict(row)
        before = prior.get(start, '-')
        better = result in RANK and (before not in RANK or RANK.index(result) < RANK.index(before))
        if before != '-' and not better:
            continue
        ident, (_, harness, symbol, literal) = next((k, v) for k, v in row.items() if v[0] == result)
        rows.append('\t'.join([f'{start:x}', owners.get(start, '-'), before, result, ident, str(len(row)),
                               str(literal), names[harness], symbol]))
        fde, lsda = compare.record_bytes(target, start)
        group = 'open' if before == '-' else 'improved'
        totals[f'{group}.{result}'].update(windows=1, fde_bytes=fde, lsda_bytes=lsda,
                                           under_8_literal_bytes=int(literal < compare.WEAK))
        if result != 'equal':
            records.append(dict(start=f'{start:x}', result=result, record=ident, harness=names[harness],
                                symbol=symbol, **base.compiled_record(ledger, start, ident)))
    (HERE / 'results.tsv').write_text('\n'.join(rows) + '\n', encoding="utf-8")
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in records), encoding="utf-8")
    hkeys = ('name', 'functions', 'bound', 'new_windows', 'new_equal', 'note')
    clean = lambda v: str(v).replace('\t', ' ').replace('\n', ' ')
    (HERE / 'harnesses.tsv').write_text('id\t' + '\t'.join(hkeys) + '\n' + ''.join(
        f'{i}\t' + '\t'.join(clean(h[k]) for k in hkeys) + '\n' for i, h in enumerate(ledger.harnesses)), encoding="utf-8")
    out = {'target_sha256': unwind.SHA256, 'rustc': '1.95.0 (59807616e 2026-04-14)',
           'harnesses_attempted': len(ledger.harnesses),
           'harnesses_with_functions': sum(1 for h in ledger.harnesses if h['functions'] > 0),
           'totals': {k: dict(v) for k, v in sorted(totals.items())}}
    (HERE / 'summary.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    return out


def check(target, rows=None, records=None):
    """Recheck every row against #115 without a compiler."""
    assets = assets_starts()
    if rows is None:
        rows = [line.split('\t') for line in (HERE / 'results.tsv').read_text(encoding="utf-8").splitlines()[1:]]
    if records is None:
        records = [json.loads(l) for l in (HERE / 'records.jsonl').read_text(encoding="utf-8").splitlines() if l.strip()]
    kept = {r['start']: r for r in records}
    totals, dropped, seen = defaultdict(Counter), 0, set()
    for start, packet, before, result, ident, nseen, literal, build, symbol in rows:
        va = int(start, 16)
        unwind.require(va not in seen, f'{start}: duplicate row')
        seen.add(va)
        unwind.require(result in RANK, f'{start}: unknown verdict {result}')
        unwind.require(before == '-' or (before in RANK and RANK.index(result) < RANK.index(before)),
                       f'{start}: prior {before} is not worse than {result}')
        if va not in assets:
            dropped += 1
        frame = target.frame(va)
        unwind.require((compare.digest(frame) == ident) == (result == 'equal'), f'{start}: verdict {result}')
        if result == 'padding':
            cfa = bytes.fromhex(kept[start]['cfa'])
            unwind.require(cfa != frame['cfa'] and unwind.trimmed(cfa) == unwind.trimmed(frame['cfa']),
                           f'{start}: padding mismatch')
        elif result != 'equal':
            unwind.require(start in kept, f'{start}: missing compiled record')
        fde, lsda = compare.record_bytes(target, va)
        group = 'open' if before == '-' else 'improved'
        totals[f'{group}.{result}'].update(windows=1, fde_bytes=fde, lsda_bytes=lsda,
                                           under_8_literal_bytes=int(int(literal) < compare.WEAK))
    saved = json.loads((HERE / 'summary.json').read_text(encoding="utf-8"))
    unwind.require({k: dict(v) for k, v in sorted(totals.items())} == saved['totals'], 'totals mismatch')
    return len(rows), dropped, saved['totals']


def controls(target):
    rows = [line.split('\t') for line in (HERE / 'results.tsv').read_text(encoding="utf-8").splitlines()[1:]]
    records = [json.loads(l) for l in (HERE / 'records.jsonl').read_text(encoding="utf-8").splitlines() if l.strip()]
    equal = next(i for i, r in enumerate(rows) if r[3] == 'equal')
    cases = []
    bad = [list(r) for r in rows]
    bad[equal][4] = ('0' if bad[equal][4][0] != '0' else '1') + bad[equal][4][1:]
    cases.append(('equal record digest altered', bad, records))
    bad = [list(r) for r in rows]
    bad[equal][3] = 'padding'
    cases.append(('equal window relabelled padding', bad, records))
    bad = [list(r) for r in rows]
    bad[equal][2] = 'equal'
    cases.append(('prior already equal', bad, records))
    bad = [list(r) for r in rows]
    del bad[equal]
    cases.append(('one equal window dropped', bad, records))
    cases.append(('duplicate window row', [list(r) for r in rows] + [list(rows[equal])], records))
    other = next((i for i, r in enumerate(rows) if r[3] != 'equal'), None)
    if other is not None:
        bad = [list(r) for r in rows]
        bad[other][4] = compare.digest(target.frame(int(bad[other][0], 16)))
        cases.append(('differing window claimed equal', bad, records))
    out = []
    for name, case_rows, case_records in cases:
        try:
            check(target, case_rows, case_records)
            out.append((name, 'ACCEPTED'))
        except Exception:
            out.append((name, 'rejected'))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--rustc-open', action='store_true')
    ap.add_argument('--cargo-open', action='store_true')
    ap.add_argument('--max-files', type=int, default=0)
    ap.add_argument('--max-crates', type=int, default=0)
    ap.add_argument('--jobs', type=int, default=4)
    ap.add_argument('--rustc-thinlto-open', action='store_true')
    ap.add_argument('--report', action='store_true')
    ap.add_argument('--open', action='store_true')
    ap.add_argument('--ingest-objects', nargs='+', metavar=('NAME', 'DIR'),
                    help='add the .o files under DIR... (a packet replay script output) to the ledger as harness NAME')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.rustc_open or args.cargo_open or args.rustc_thinlto_open or args.report or args.open or args.ingest_objects:
        assets = assets_starts()
        prior = committed_prior(target)
        owners = upstream_owners(base.window_owners())
        ledger = base.make_filtered_ledger(target, prior)
        install_filter(assets)
        if args.open:
            counts = base.discover_open_packets(ledger, prior, owners)
            print(sum(counts.values()), 'open assets windows')
            for pkt, n in counts.most_common():
                print(n, pkt)
        if args.rustc_open:
            base.run_rustc_open(ledger, prior, owners, args.jobs, args.max_files)
        if args.cargo_open:
            base.run_cargo_open(ledger, prior, owners, args.jobs, args.max_crates, 1, False)
        if args.ingest_objects:
            ingest_objects(ledger, args.ingest_objects[0], args.ingest_objects[1:])
        if args.rustc_thinlto_open:
            run_thinlto_open(ledger, prior, owners)
        if args.report:
            out = report(ledger, target, prior, owners, assets)
            print('REPORT:', json.dumps(out['totals'], indent=1), flush=True)
        return
    rows, dropped, totals = check(target)
    print(f'{rows} windows rechecked against #115 ({dropped} no longer registered assets)')
    print(json.dumps(totals, indent=1))
    ctrl = controls(target)
    for name, outcome in ctrl:
        print(f'control: {name}: {outcome}')
    unwind.require(all(o == 'rejected' for _, o in ctrl), 'a negative control was accepted')


if __name__ == '__main__':
    main()
