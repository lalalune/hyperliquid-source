#!/usr/bin/env python3
"""Replay 29 additional Storage records using the original verifier and classifier."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, default=HERE.parents[2])
parser.add_argument('--objects', type=Path, help='scratch folder populated by build.sh')
parser.add_argument('--record', action='store_true', help='generate records from a fresh object directory')
parser.add_argument('--self-test', action='store_true')
parser.add_argument('--sources', action='store_true', help='also check the pinned source revision')
args = parser.parse_args()
ROOT = args.root.resolve()
PRIOR = ROOT / 'research/work-items/RE-009-i3910-storage-reference-check'
sys.path.insert(0, str(PRIOR))
import verify  # noqa: E402
import refs  # noqa: E402
import deeper  # noqa: E402

require = refs.require
SUBJECTS = json.loads((HERE / 'scope.json').read_bytes())
STARTS = [r['start'] for r in SUBJECTS]
GROUP = {19: 'tracker', 27: 'tracker', 153: 'route', 187: 'snapshot', 194: 'snapshot', 952: 'snapshot'}
WANTED = {key: [int(r['start'], 16) for r in SUBJECTS if GROUP[r['bytes']] == key]
          for key in ('tracker', 'route', 'snapshot')}


def rows(target, folder):
    """Each input contains the object set of exactly one build."""
    library = refs.placer.library()
    picked, trials = [], []
    for name in ('snapshot', 'snapshot2', 'snapshot4', 'tracker', 'route', 'plain', 'writer'):
        role = 'snapshot' if name.startswith('snapshot') else 'route' if name in ('plain', 'writer') else name
        wanted = WANTED[role] if name == role or role == 'route' else [0x2480b30, 0x24832e0]
        candidates = refs.windows(folder / name, target, wanted, library)
        for row in candidates:
            row.pop('body')
            row['harness'] = 'twin-' + name
            verify.check(target, row)
        require({int(row['start'], 16) for row in candidates} == set(wanted), name + ' missing callers')
        chosen = refs.best(candidates)
        if role == name:
            picked.extend(chosen)
        trials.extend(candidates)
        print(name, verify.summary(chosen))
    return refs.best(picked), sorted(trials, key=lambda r: (int(r['start'], 16), r['harness'], json.dumps(r)))


def serialize(records):
    return '[\n' + ',\n'.join(json.dumps(row, separators=(',', ':')) for row in records) + '\n]\n'


def compare(target, records, trials):
    require(len(set(STARTS)) == len(SUBJECTS) == 29, 'assigned scope')
    require([r['start'] for r in records] == STARTS, 'duplicate, missing or extra caller')
    baseline = json.loads((PRIOR.parent / 'RE-009-i3910-storage-integration/baseline' / 'records.json').read_bytes())
    require(len(baseline) == 97 and not set(STARTS).intersection(r['start'] for r in baseline), 'prior overlap')
    for scope, record in zip(SUBJECTS, records):
        require(scope['bytes'] == record['bytes'], 'extent')
        require(record['harness'] == 'twin-' + GROUP[scope['bytes']], 'wrong harness')
    for row in records + trials:
        require(row['start'] in STARTS, 'out of scope')
        verify.check(target, row)
    primary = [row for row in trials if row['harness'] in ('twin-snapshot', 'twin-route', 'twin-tracker')]
    require(refs.best(primary) == records, 'record not selected from complete primary candidates')
    for harness, failed_offsets in [('twin-snapshot2', [130]), ('twin-snapshot4', [25, 141])]:
        rejected = refs.best([r for r in trials if r['harness'] == harness])
        require([r['start'] for r in rejected] == ['0x2480b30', '0x24832e0'], harness)
        for r in rejected:
            require([f['offset'] for f in r['fields'] if f['class'] not in refs.SAME] == failed_offsets, harness)
    for name, counts in [('twin-plain', (30, 0)), ('twin-writer', (23, 0))]:
        rr = refs.best([r for r in trials if r['harness'] == name])
        passes = sum(f['class'] in refs.SAME for r in rr for f in r['fields'])
        complete = sum(all(f['class'] in refs.SAME for f in r['fields']) for r in rr)
        require(len(rr) == 5 and (passes, complete) == counts, name)
    require(sum(r['bytes'] for r in records) == 13463, 'bytes')
    require(sum(len(r['fields']) for r in records) == 406, 'fields')
    print('PASS', verify.summary(records))
    print('PASS', len(trials), 'complete candidates checked including the rejected builds')


def controls(target, records, trials):
    reject = [
        ('caller digest', 'code', lambda r, f: r.update(sha256='0' * 64)),
        ('extent', 'code', lambda r, f: r.update(bytes=r['bytes'] - 1)),
        ('wrong operand', 'code', lambda r, f: f.update(to=hex(int(f['to'], 16) + 16))),
        ('delta', 'code', lambda r, f: f.update(delta=f['delta'] + 1)),
        ('callee digest', 'code', lambda r, f: f['compiled'].update(sha256='0' * 64)),
        ('repeated field', 'code', lambda r, f: r['fields'].append(f)),
        ('dropped field', 'code', lambda r, f: r['fields'].remove(f)),
        ('import name', 'symbol', lambda r, f: f['compiled'].update(undefined='unresolved')),
        ('wrong class', 'other', lambda r, f: f.update({'class': 'code'})),
    ]
    for desc, kind, change in reject:
        row, i = next((r, i) for r in records + trials for i, f in enumerate(r['fields'])
                      if f['class'] == kind and (kind != 'symbol' or f['to'] == '_Unwind_Resume'))
        modified = copy.deepcopy(row)
        change(modified, modified['fields'][i])
        try:
            verify.check(target, modified)
        except (ValueError, SystemExit, AssertionError):
            continue
        raise ValueError('control accepted ' + desc)
    print('PASS', len(reject), 'damaged records refused')


def main():
    target = refs.Target()
    require(hashlib.sha256(target.elf.data).hexdigest() == TARGET, 'target fingerprint')
    if args.sources:
        def pins(file):
            return {path: digest for digest, path in
                    (line.split('  ', 1) for line in (HERE / file).read_text(encoding="utf-8").splitlines())}

        original, changed = pins('INPUTS.sha256'), pins('inputs-55e6c914.sha256')
        require(len(original) == 535 and len(changed) == 4 and changed.keys() < original.keys(), 'source scope')
        actual = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in original}
        # Select a complete snapshot. A mixture of the two revisions must fail.
        expected = original if actual == original else original | changed
        for path, digest in expected.items():
            require(actual[path] == digest, path)
        print('PASS source digest list', len(expected), 'original' if actual == original else '55e6c914')
    if args.record:
        require(args.objects, '--record requires --objects')
    if args.objects:
        picked, candidates = rows(target, args.objects)
        deeper_rows = deeper.capture(target, args.objects, candidates)
        for name, generated in (('records.json', picked), ('trials.json', candidates), ('deeper.json', deeper_rows)):
            text = serialize(generated)
            if args.record:
                (HERE / name).write_text(text, encoding="utf-8")
            require(text == (HERE / name).read_text(encoding="utf-8"), 'compiler replay changed ' + name)
        print('PASS compiler replay')
    records = json.loads((HERE / 'records.json').read_bytes())
    trials = json.loads((HERE / 'trials.json').read_bytes())
    compare(target, records, trials)
    deeper.check(target, trials, json.loads((HERE / 'deeper.json').read_bytes()))
    if args.self_test:
        controls(target, records, trials)


if __name__ == '__main__':
    main()
