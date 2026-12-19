#!/usr/bin/env python3
"""Repeat the RE-002-node115-integrated-node-linked-bodies measurement on a newer hl-node build.

Uses that packet's linked_bodies.py unchanged (imported, not copied) and keeps its records.json
untouched; this packet's own records.json holds the new run.

  rerun.py --run LABEL=ELF [...]   measure built executables, rewrite this packet's records.json
  rerun.py                         replay this packet's recorded first-party hits on #115 and
                                   print the comparison with the original packet's release run
"""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / 'RE-002-node115-integrated-node-linked-bodies'


def load_tool():
    spec = importlib.util.spec_from_file_location('linked_bodies', ORIGINAL / 'linked_bodies.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def own_totals(run):
    own = [v for k, v in run['groups'].items() if k.startswith('own/')]
    return {key: sum(v[key] for v in own) for key in
            ('functions', 'bytes', 'masked', 'masked_bytes', 'consistent', 'consistent_bytes')}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--run', nargs='+', metavar='LABEL=ELF')
    args = ap.parse_args()
    lb = load_tool()
    records = HERE / 'records.json'
    if args.run:
        runs = {label: lb.measure(path) for label, path in (item.split('=', 1) for item in args.run)}
        doc = {'schema_version': 1, 'target_sha256': lb.TARGET_SHA256, 'small_below': lb.SMALL, 'runs': runs}
        records.write_text(json.dumps(doc, indent=1) + '\n')
    doc = json.loads(records.read_text())
    print(f'{lb.check(doc, lb.Elf(lb.TARGET))} recorded first-party body placements replayed on #115')
    before = json.loads((ORIGINAL / 'records.json').read_text())['runs']
    for label, run in doc['runs'].items():
        now, old = own_totals(run), own_totals(before[label]) if label in before else None
        print(label, 'first-party now', now)
        if old:
            print(label, 'first-party in original packet', old)
        hits = {h['symbol'] for h in run['first_party_hits'] if h['consistent_targets']}
        old_hits = {h['symbol'] for h in before.get(label, {}).get('first_party_hits', []) if h['consistent_targets']}
        print(label, 'with references corresponding: gained', sorted(hits - old_hits), 'lost', sorted(old_hits - hits))
        print(label, 'registered first-party windows reached', run['registered_first_party_windows_reached'],
              'of', run['registered_first_party_windows'])
    return 0


if __name__ == '__main__':
    sys.exit(main())
