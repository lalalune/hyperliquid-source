"""Transport unwind sweep, second pass: owning packets that build through their own build.sh (#3911, #11364).

The first pass (RE-002-i11364-unwind-sweep-transport) compiles standalone .rs files and Cargo harnesses only.
This pass runs the build.sh of the packets listed in PACKETS into a scratch directory, ingests every ELF
relocatable object they leave there, binds a compiled function to a #115 transport window only when its code
equals the window outside relocation fields, and compares FDE and LSDA with the rules of the first pass.

  verify.py                      recheck results.tsv against #115 without a compiler, plus negative controls
  verify.py --scripts --report   rebuild (needs rustc 1.95.0, offline cargo) and rewrite results
"""
import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIRST = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-transport'
spec = importlib.util.spec_from_file_location('unwind_sweep_transport_first', FIRST / 'verify.py')
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)
sweep.HERE = HERE
base, compare, unwind = sweep.base, sweep.compare, sweep.unwind
WORK = Path(os.environ.get('UNWIND_SWEEP_WORK', ROOT / 'work/unwind-sweep-transport-scripts'))
base.WORK = WORK
check, controls = sweep.check, sweep.controls

PACKETS = [
    'RE-001-node115-residual-stream-channels',
    'RE-012-node115-channel-forwarder-workers',
    'RE-012-i3911-gossip-request-polls',
    'RE-012-i3911-gossip-exchange-poll',
    'RE-012-i3911-gossip-request-inlined',
    'RE-001-node115-bytes-1111-b',
    'RE-002-node115-tcp-traffic-order-link',
    'RE-012-node115-ip-semaphore-constructor',
    'RE-012-i3911-forward-capture',
    'RE-012-i3911-alert-decoder',
    'RE-012-i3911-lz4-decoder',
    'RE-002-node115-config-median-user-state-readers',
]


def run_scripts(ledger, packets, keep=False):
    for name in packets:
        out = WORK / 'build' / name
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        began = time.time()
        r = subprocess.run(['bash', str(ROOT / 'research/work-items' / name / 'build.sh')] + [os.path.relpath(out / d, ROOT) for d in 'ab'],
                           cwd=ROOT, capture_output=True, text=True)
        tail = (r.stderr.strip().splitlines() or [''])[-1][:200]
        note = 'build.sh ok' if r.returncode == 0 else f'build.sh exit {r.returncode}: {tail}'
        objs = list(compare.objects(out))
        same, compare.SAME = compare.SAME, ('equal',)
        try:
            res = ledger.add_objects('research/work-items/' + name, objs, note, time.time() - began)
        finally:
            compare.SAME = same
        print(name, len(objs), 'objects', json.dumps(res, sort_keys=True), flush=True)
        if not keep:
            shutil.rmtree(out, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--scripts', action='store_true')
    ap.add_argument('--report', action='store_true')
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--only', nargs='*')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.scripts or args.report:
        transport = sweep.transport_starts()
        prior = sweep.committed_prior(target)
        owners = sweep.upstream_owners(base.window_owners())
        ledger = base.make_filtered_ledger(target, prior)
        if args.scripts:
            run_scripts(ledger, args.only or PACKETS, args.keep)
        if args.report:
            out = sweep.report(ledger, target, prior, owners, transport)
            print('REPORT:', json.dumps(out['totals'], indent=1, sort_keys=True), flush=True)
        return
    rows, dropped, totals = sweep.check(target)
    print(f'{rows} windows rechecked against #115 ({dropped} no longer registered transport)')
    print(json.dumps(totals, indent=1, sort_keys=True))
    ctrl = sweep.controls(target)
    for name, outcome in ctrl:
        print(f'control: {name}: {outcome}')
    unwind.require(all(o == 'rejected' for _, o in ctrl), 'a negative control was accepted')


if __name__ == '__main__':
    main()
