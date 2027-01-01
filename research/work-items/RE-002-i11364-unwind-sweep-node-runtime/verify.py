#!/usr/bin/env python3
"""RE-002 #11364 / #3927: unwind sweep restricted to node #115 windows registered to component node-runtime.

Reuses the build and binding machinery of RE-002-i11364-unwind-sweep-w1/verify.py (which uses the reader
and relocation-qualified code binding of RE-002-node115-unwind-comparison/compare.py). Only packets that
own a node-runtime window with no equal unwind verdict in any committed ledger are compiled, and only node-runtime
windows are reported. A compiled function is bound to a #115 window only when its code equals the window
outside relocation fields; its .eh_frame record and LSDA are then compared with the #115 record.

  verify.py                            recheck results.tsv against #115 (offline, no compiler)
  verify.py --open                     list open node-runtime windows per owning packet
  verify.py --rustc-open --cargo-open  compile standalone .rs probes and Cargo harnesses of open node-runtime packets
  verify.py --build-sh                 run the build.sh of open node-runtime packets into fresh work/ folders
  verify.py --recipes                  run the README invocations of the multi-argument build.sh scripts (RECIPES)
  verify.py --jem-shim                 rebuild jem_shim packets with the rustc commands their rebuild.py records
  verify.py --report                   write results.tsv, records.jsonl, harnesses.tsv, summary.json

Build output goes to UNWIND_SWEEP_WORK (default work/unwind-sweep-node-runtime). The captured #115 binary is
parsed statically, never executed. Compiled harnesses are never linked or run.
"""
import argparse
from collections import Counter, defaultdict
import importlib.util
import json
import os
import re
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
W1 = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-w1'
spec = importlib.util.spec_from_file_location('unwind_sweep_w1_base', W1 / 'verify.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
compare, unwind = base.compare, base.unwind
base.WORK = Path(os.environ.get('UNWIND_SWEEP_WORK', ROOT / 'work/unwind-sweep-node-runtime'))
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import unwind_registry  # noqa: E402

RANK = ('equal', 'padding', 'call-site-ranges', 'cfa-and-table')
COMPONENT = 'node-runtime'


def component_starts():
    return {w['start'] for w in byte_progress.load_registry(ROOT)['windows']
            if w.get('target', 'node115') == 'node115' and w.get('component') == COMPONENT}


def committed_prior(target):
    """Best verdict per window over every committed ledger except this packet."""
    mine = str(HERE.relative_to(ROOT))
    return {va: rec['result'] for va, rec in
            unwind_registry.import_ledgers(target, ROOT, exclude=(mine + '/results.tsv',)).items()}


def upstream_owners(owners):
    """Point exact-copy node-runtime windows at the packet that compiled their body.

    Exact-copy windows name their source window in the label; they take that window's packet.
    """
    out = dict(owners)
    copy = re.compile(r'(?:copy of|body as) node115-[A-Za-z0-9_-]+? [(]0x([0-9a-f]+)[)]')
    for w in byte_progress.load_registry(ROOT)['windows']:
        if w.get('component') != COMPONENT or 'exact-copy-registration' not in w.get('source', {}).get('path', ''):
            continue
        m = copy.search(w.get('label', ''))
        if m and int(m[1], 16) in out:
            out[w['start']] = out[int(m[1], 16)]
    return out


def install_filter(scope):
    def discover(ledger, prior, owners):
        counts = Counter()
        for start in ledger.windows:
            if start not in scope or prior.get(start) == 'equal':
                continue
            row = ledger.rows.get(start)
            if row and compare.verdict(row) == 'equal':
                continue
            counts[owners.get(start, '-')] += 1
        return counts
    base.discover_open_packets = discover


def run_build_sh(ledger, prior, owners, max_scripts=0, timeout=3600):
    """Run the build.sh of each open node-runtime packet into a fresh work/ folder and ingest every ELF object it leaves.

    Packet scripts take a fresh output path under work/ (a directory, or a suffix of one). Every folder the script
    creates in work/ is scanned for *.o, ingested with the same code-binding rule, then removed.
    """
    import shutil
    import subprocess
    import time
    done = {h['name'] for h in ledger.harnesses if h['functions'] > 0}
    counts = base.discover_open_packets(ledger, prior, owners)
    scripts = []
    for pkt, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        script = ROOT / 'research/work-items' / pkt / 'build.sh'
        rel = str(script.relative_to(ROOT))
        if pkt != '-' and script.is_file() and rel not in done:
            scripts.append((cnt, pkt, script, rel))
    if max_scripts > 0:
        scripts = scripts[:max_scripts]
    print(f'build-sh: {len(scripts)} packet build scripts', flush=True)
    work = ROOT / 'work'
    work.mkdir(exist_ok=True)
    same, compare.SAME = compare.SAME, ('equal',)
    try:
        for idx, (cnt, pkt, script, rel) in enumerate(scripts, 1):
            began = time.time()
            before = set(work.iterdir())
            note = ''
            for arg in (f'work/uws-{idx}-{os.getpid()}', f'uws{idx}x{os.getpid()}'):
                try:
                    run = subprocess.run(['bash', str(script), arg], cwd=ROOT, capture_output=True, text=True,
                                         timeout=timeout, stdin=subprocess.DEVNULL)
                    errs = [l for l in (run.stderr or '').splitlines() if l.strip()]
                    note = '' if run.returncode == 0 else f'exit {run.returncode}: ' + (errs[-1] if errs else '')[:120]
                except subprocess.TimeoutExpired:
                    note = 'timeout'
                if set(work.iterdir()) - before:
                    break
            new = sorted(set(work.iterdir()) - before)
            blobs = []
            for folder in new:
                if folder.is_dir():
                    blobs.extend(compare.objects(folder))
            row = ledger.add_objects(rel, blobs, note.replace(str(ROOT) + '/', ''), time.time() - began)
            ledger.save()
            for folder in new:
                shutil.rmtree(folder, ignore_errors=True) if folder.is_dir() else folder.unlink()
            print(f'  [sh {idx}/{len(scripts)}] ({cnt}w {pkt}) objects={len(blobs)} fn={row["functions"]} '
                  f'bound={row["bound"]} +win={row["new_windows"]} +eq={row["new_equal"]} '
                  f'{int(time.time() - began)}s {note[:60]}', flush=True)
    finally:
        compare.SAME = same


LOCKS10 = ("CARGO_TARGET_DIR=$PWD/work/locks10 cargo +1.95.0 build --offline --locked --release -j2 "
           "--manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml")
RAY12 = ("CARGO_TARGET_DIR=$PWD/work/ray12 cargo +1.95.0 build --offline --locked --release -j2 "
         "--manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core")
RECIPES = [
    ("RE-001-foundation-ip-load-2c7e4d0", ["bash PKT/build.sh OUT16 16", "bash PKT/build.sh OUT12 12"]),
    ("RE-001-node115-driver-timing", ["bash PKT/build.sh OUTa OUTdeps"]),
    ("RE-012-i3911-gossip-request-polls", ["bash PKT/build.sh OUTa OUTb"]),
    ("RE-012-node115-greeting-install-5444fa0", [LOCKS10, RAY12, "bash PKT/build.sh OUTb builder",
     "bash PKT/build.sh OUTc cleanup", "bash PKT/build.sh OUTs single", "bash PKT/build.sh OUTk scalar"]),
    ("RE-012-node115-height-jobs-5660430", [LOCKS10, RAY12, "bash PKT/build.sh OUTs selected",
     "bash PKT/build.sh OUTd default"]),
    ("RE-012-node115-time-lock-worker-cleanup", [
     "bash PKT/../RE-012-node115-node-time-lock-directory/projections/build.sh OUTh", "bash PKT/build.sh OUTw OUTh"]),
]


def run_recipes(ledger, timeout=3600):
    """Run the README-recorded invocations of packets whose build.sh takes more than one argument.

    RECIPES repeats each invocation (PKT = packet folder, OUT = a fresh work/ prefix); prerequisite builds go to the
    fixed work/ paths the scripts read. Every ELF object left in new work/ folders is ingested, then the folders go.
    """
    import shutil
    import subprocess
    import time
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    same, compare.SAME = compare.SAME, ("equal",)
    try:
        for idx, (pkt, cmds) in enumerate(RECIPES, 1):
            began = time.time()
            before = set(work.iterdir())
            pdir = "research/work-items/" + pkt
            out = "work/uwsr%dx%d" % (idx, os.getpid())
            note = ""
            for cmd in cmds:
                try:
                    run = subprocess.run(["bash", "-c", cmd.replace("PKT", pdir).replace("OUT", out)], cwd=ROOT,
                                         capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
                    if run.returncode:
                        errs = [l for l in (run.stderr or "").splitlines() if l.strip()]
                        note = "exit %d: " % run.returncode + (errs[-1] if errs else "")[:120]
                        break
                except subprocess.TimeoutExpired:
                    note = "timeout"
                    break
            new = sorted(set(work.iterdir()) - before)
            blobs = []
            for folder in new:
                if folder.is_dir():
                    blobs.extend(compare.objects(folder))
            row = ledger.add_objects(pdir + "/build.sh (recipe)", blobs, note.replace(str(ROOT) + "/", ""),
                                     time.time() - began)
            ledger.save()
            for folder in new:
                shutil.rmtree(folder, ignore_errors=True) if folder.is_dir() else folder.unlink()
            print("  [recipe %d/%d] (%s) objects=%d fn=%d bound=%d +win=%d +eq=%d %ds %s" % (
                idx, len(RECIPES), pkt, len(blobs), row["functions"], row["bound"], row["new_windows"],
                row["new_equal"], int(time.time() - began), note[:60]), flush=True)
    finally:
        compare.SAME = same


def run_jem_shim(ledger, prior, owners):
    """Rebuild packets whose rebuild.py links a zero-dependency jem_shim rlib, with the flags that rebuild.py records.

    rebuild.py builds in a temporary folder that it removes, so the same two rustc commands are run here and the
    *.rcgu.o files they leave (-C save-temps) are ingested. The crate name and codegen-units are read from rebuild.py.
    """
    import shutil
    import subprocess
    import tempfile
    import time
    done = {h['name'] for h in ledger.harnesses if h['functions'] > 0}
    counts = base.discover_open_packets(ledger, prior, owners)
    work = base.WORK / 'jem-shim'
    work.mkdir(parents=True, exist_ok=True)
    same, compare.SAME = compare.SAME, ('equal',)
    try:
        for pkt, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            d = ROOT / 'research/work-items' / pkt
            script = d / 'rebuild.py'
            if pkt == '-' or not (d / 'jem_shim.rs').is_file() or not script.is_file():
                continue
            text = script.read_text()
            names = [n for n in re.findall(r'--crate-name=([A-Za-z0-9_]+)', text) if n != 'jem_shim']
            cgu = re.findall(r'"codegen-units=([0-9]+)"', text)
            if len(set(names)) != 1 or len(set(cgu)) != 1 or not (d / f'{names[0]}.rs').is_file():
                print(f'  [jem] {pkt}: recipe not recognised', flush=True)
                continue
            rel = str(script.relative_to(ROOT)) + ' (jem_shim recipe)'
            if rel in done:
                continue
            began = time.time()
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                out = Path(tmp)
                common = ['rustc', '+1.95.0', '--edition=2024', '-C', 'opt-level=3', '-C', 'overflow-checks=yes']
                steps = [common + ['--crate-type=rlib', '--crate-name=jem_shim', '-o', str(out / 'libjem_shim.rlib'),
                                   str(d / 'jem_shim.rs')],
                         common + ['--crate-type=bin', f'--crate-name={names[0]}', '-C', 'lto=thin', '-C',
                                   f'codegen-units={cgu[0]}', '-C', 'save-temps', '--extern',
                                   f'jem_shim={out / "libjem_shim.rlib"}', '-o', str(out / 'probe'),
                                   str(d / f'{names[0]}.rs')]]
                note = ''
                for cmd in steps:
                    run = subprocess.run(cmd, cwd=out, capture_output=True, text=True, timeout=1800)
                    if run.returncode:
                        note = (run.stderr.strip().splitlines() or ['failed'])[-1][:120]
                        break
                blobs = [p.read_bytes() for p in sorted(out.glob('*.rcgu.o'))]
                row = ledger.add_objects(rel, blobs, note, time.time() - began)
            ledger.save()
            print(f'  [jem] ({cnt}w {pkt}) objects={len(blobs)} fn={row["functions"]} bound={row["bound"]} '
                  f'+win={row["new_windows"]} +eq={row["new_equal"]} {int(time.time() - began)}s {note[:60]}', flush=True)
    finally:
        compare.SAME = same


def report(ledger, target, prior, owners, scope):
    names = [h['name'] for h in ledger.harnesses]
    rows = ['start\tpacket\tprior\tresult\trecord\tseen\tliteral\tbuild\tsymbol']
    records, totals = [], defaultdict(Counter)
    for start, row in sorted(ledger.rows.items()):
        if start not in ledger.windows or start not in scope:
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
    (HERE / 'results.tsv').write_text('\n'.join(rows) + '\n')
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in records))
    hkeys = ('name', 'functions', 'bound', 'new_windows', 'new_equal', 'note')
    clean = lambda v: str(v).replace('\t', ' ').replace('\n', ' ')
    (HERE / 'harnesses.tsv').write_text('id\t' + '\t'.join(hkeys) + '\n' + ''.join(
        f'{i}\t' + '\t'.join(clean(h[k]) for k in hkeys) + '\n' for i, h in enumerate(ledger.harnesses)))
    out = {'target_sha256': unwind.SHA256, 'rustc': '1.95.0 (59807616e 2026-04-14)',
           'harnesses_attempted': len(ledger.harnesses),
           'harnesses_with_functions': sum(1 for h in ledger.harnesses if h['functions'] > 0),
           'totals': {k: dict(v) for k, v in sorted(totals.items())}}
    (HERE / 'summary.json').write_text(json.dumps(out, indent=1) + '\n')
    return out


def check(target, rows=None, records=None):
    """Recheck every row against #115 without a compiler."""
    scope = component_starts()
    if rows is None:
        rows = [line.split('\t') for line in (HERE / 'results.tsv').read_text().splitlines()[1:]]
    if records is None:
        records = [json.loads(l) for l in (HERE / 'records.jsonl').read_text().splitlines() if l.strip()]
    kept = {r['start']: r for r in records}
    totals, dropped, seen = defaultdict(Counter), 0, set()
    for start, packet, before, result, ident, nseen, literal, build, symbol in rows:
        va = int(start, 16)
        unwind.require(va not in seen, f'{start}: duplicate row')
        seen.add(va)
        unwind.require(result in RANK, f'{start}: unknown verdict {result}')
        unwind.require(before == '-' or (before in RANK and RANK.index(result) < RANK.index(before)),
                       f'{start}: prior {before} is not worse than {result}')
        if va not in scope:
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
    saved = json.loads((HERE / 'summary.json').read_text())
    unwind.require({k: dict(v) for k, v in sorted(totals.items())} == saved['totals'], 'totals mismatch')
    return len(rows), dropped, saved['totals']


def controls(target):
    rows = [line.split('\t') for line in (HERE / 'results.tsv').read_text().splitlines()[1:]]
    records = [json.loads(l) for l in (HERE / 'records.jsonl').read_text().splitlines() if l.strip()]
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
    ap.add_argument('--report', action='store_true')
    ap.add_argument('--build-sh', action='store_true')
    ap.add_argument('--recipes', action='store_true')
    ap.add_argument('--jem-shim', action='store_true')
    ap.add_argument('--max-scripts', type=int, default=0)
    ap.add_argument('--open', action='store_true')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.rustc_open or args.cargo_open or args.build_sh or args.recipes or args.jem_shim or args.report or args.open:
        scope = component_starts()
        prior = committed_prior(target)
        owners = upstream_owners(base.window_owners())
        ledger = base.make_filtered_ledger(target, prior)
        install_filter(scope)
        if args.open:
            counts = base.discover_open_packets(ledger, prior, owners)
            print(sum(counts.values()), 'open node-runtime windows')
            for pkt, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
                print(n, pkt)
        if args.rustc_open:
            base.run_rustc_open(ledger, prior, owners, args.jobs, args.max_files)
        if args.cargo_open:
            base.run_cargo_open(ledger, prior, owners, args.jobs, args.max_crates, 1, False)
        if args.build_sh:
            run_build_sh(ledger, prior, owners, args.max_scripts)
        if args.recipes:
            run_recipes(ledger)
        if args.jem_shim:
            run_jem_shim(ledger, prior, owners)
        if args.report:
            out = report(ledger, target, prior, owners, scope)
            print('REPORT:', json.dumps(out['totals'], indent=1), flush=True)
        return
    rows, dropped, totals = check(target)
    print(f'{rows} windows rechecked against #115 ({dropped} no longer registered node-runtime)')
    print(json.dumps(totals, indent=1))
    ctrl = controls(target)
    for name, outcome in ctrl:
        print(f'control: {name}: {outcome}')
    unwind.require(all(o == 'rejected' for _, o in ctrl), 'a negative control was accepted')


if __name__ == '__main__':
    main()
