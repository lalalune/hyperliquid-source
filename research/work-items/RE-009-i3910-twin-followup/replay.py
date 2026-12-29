#!/usr/bin/env python3
"""Recheck exactly four #3910 route callers against Linux x86-64 node #115."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, default=HERE.parents[2])
parser.add_argument('--objects', type=Path, help='fresh build.sh directory')
parser.add_argument('--record', action='store_true', help='write fresh results, requires --objects')
parser.add_argument('--sources', action='store_true', help='also verify the pinned source snapshot')
parser.add_argument('--self-test', action='store_true')
args = parser.parse_args()
ROOT = args.root.resolve()
WORK = ROOT / 'research/work-items'
PRIOR = WORK / 'RE-009-i3910-twin-reference'
sys.path.insert(0, str(WORK / 'RE-009-i3910-storage-reference-check'))
import verify  # noqa: E402
import refs  # noqa: E402
import linked  # noqa: E402

require = refs.require
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STARTS = ['0x51b2d90', '0x5b0a510', '0x5b0d4b0', '0x5b27940']
MODES = {'selected': 'twin-followup', 'partition': 'twin-followup-partition', 'original': 'twin-followup-original'}


def pins(path):
    return {f: sha for sha, f in (line.split('  ', 1) for line in path.read_text(encoding="utf-8").splitlines())}


def sources():
    # Reuse the frozen dependency list. The four changed source hashes take precedence.
    hashes = pins(PRIOR / 'INPUTS.sha256')
    hashes.update(pins(HERE / 'INPUTS.sha256'))
    for name, want in hashes.items():
        require(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == want, 'input ' + name)
    print('PASS', len(hashes), 'source and comparator pins')


def prior():
    name = PRIOR / 'records.json'
    data = name.read_bytes()
    require(hashlib.sha256(data).hexdigest() == pins(HERE / 'INPUTS.sha256')[str(name.relative_to(ROOT))],
            'prior record digest')
    return [r for r in json.loads(data) if r['start'] in STARTS]


def generate(target):
    library = refs.placer.library()
    trials = []
    for folder, name in MODES.items():
        path = args.objects / folder
        require((path / 'use_routes').is_file(), 'missing native link ' + folder)
        files = [p for p in path.rglob('*.o') if 'no-opt' not in p.name]
        require({(p.parent, p.name.split('.')[0]) for p in files} == {(path, 'use_routes')}, 'mixed graph')
        rows = refs.windows(path, target, [int(s, 16) for s in STARTS], library)
        for row in rows:
            row.pop('body')
            row['harness'] = name
            verify.check(target, row)
        trials.extend(sorted(rows, key=lambda r: (r['start'], r['symbol'])))
        print(folder, len(rows), 'complete candidates', verify.summary(refs.best(rows)))
    selected = refs.best([r for r in trials if r['harness'] == MODES['selected']])
    children = linked.extract(args.objects / 'selected/use_routes', selected, args.self_test)
    return selected, trials, children


def compare(target, selected, trials):
    baseline = prior()
    require([r['start'] for r in baseline] == STARTS, 'unexpected prior scope')
    require([r['start'] for r in selected] == STARTS, 'unexpected selection')
    require(len(trials) == 24, 'missing trial')
    symbols = {r['symbol'] for r in baseline}
    require(len(symbols) == 2, 'expected two strides')
    for mode, name in MODES.items():
        rows = [r for r in trials if r['harness'] == name]
        require(len(rows) == 8 and {(r['start'], r['symbol']) for r in rows}
                == {(a, b) for a in STARTS for b in symbols}, 'candidate matrix')
        for row in rows:
            expected = next(r for r in baseline if r['start'] == row['start'])
            same_width = row['symbol'] == expected['symbol']
            failures = [f['offset'] for f in row['fields'] if f['class'] not in refs.SAME]
            want = [60, 85, 112, 135] if mode == 'original' else [85, 135]
            if mode == 'selected' and same_width:
                want = []
            require(failures == want, 'control or monomorphization changed')
    for row in baseline + selected + trials:
        verify.check(target, row)
    require(selected == refs.best([r for r in trials if r['harness'] == MODES['selected']]),
            'not a whole primary candidate')
    for before, after in zip(baseline, selected):
        require(before['bytes'] == after['bytes'] == 153 and len(after['fields']) == 8, 'extent or count')
        for key in ('start', 'symbol', 'sha256'):
            require(before[key] == after[key], 'caller identity')
        for old, new in zip(before['fields'], after['fields'], strict=True):
            if old['offset'] in (60, 112):
                require(all(old[k] == new[k] for k in ('offset', 'kind', 'delta', 'to')), 'writer edge')
                require(old['class'] == 'other' and new['class'] == 'code', 'expected writer improvement')
                require(old['compiled']['size'] == 163 and new['compiled']['size'] == 360, 'writer size')
            else:
                require(old['class'] in refs.SAME and old == new, 'changed prior positive')
    print('PASS 4 callers / 612 B, 32 of 32 fields, 24 prior positives unchanged, 8 writer fields improved')
    print('PASS all 24 candidate rows including both wrong-width and compiler controls')


def combined(target, selected):
    original = json.loads((PRIOR / 'records.json').read_bytes())
    rows = refs.best(original + selected)
    require(len(original) == len(rows) == 29 and sum(r in original for r in rows) == 25 and
            all(r in rows for r in selected), 'prior scope or selection changed')
    for row in rows:
        verify.check(target, row)
    fields = [f for r in rows for f in r['fields']]
    require(len(fields) == 406 and all(f['class'] in refs.SAME for f in fields), 'combined prior fields')
    print('COMBINED', verify.summary(rows))


def rejected(label, check):
    try:
        check()
    except (ValueError, SystemExit, AssertionError, KeyError):
        return
    raise ValueError('unexpected acceptance of ' + label)


def controls(target, selected, trials):
    tests = [
        ('extent', lambda r, f: r.update(bytes=152)),
        ('caller digest', lambda r, f: r.update(sha256='0' * 64)),
        ('other writer', lambda r, f: f[2].update(to='0x5b1f1c0')),
        ('unwind path', lambda r, f: f[4].update(delta=1)),
        ('writer size', lambda r, f: f[2]['compiled'].update(size=359)),
        ('writer mask', lambda r, f: f[2]['compiled']['fields'].pop()),
        ('writer digest', lambda r, f: f[2]['compiled'].update(sha256='0' * 64)),
        ('duplicate', lambda r, f: f.append(f[-1])),
        ('missing', lambda r, f: f.pop(3)),
        ('import', lambda r, f: f[6]['compiled'].update(undefined='other')),
    ]
    for label, change in tests:
        row = copy.deepcopy(selected[0])
        change(row, row['fields'])
        rejected(label, lambda: verify.check(target, row))
    alternate = next(r for r in trials if r['harness'] == MODES['selected'] and
                     r['start'] == STARTS[0] and r['symbol'] != selected[0]['symbol'])
    bad = copy.deepcopy(alternate)
    bad['fields'][3]['class'] = 'code'
    rejected('wrong stride', lambda: verify.check(target, bad))
    rejected('row substitution', lambda: compare(target, [alternate] + selected[1:], trials))
    rejected('missing trial', lambda: compare(target, selected, trials[:-1]))
    print('PASS', len(tests) + 3, 'record corruption controls')


def main():
    require(not args.record or args.objects, '--record requires --objects')
    target = refs.Target()
    require(hashlib.sha256(target.elf.data).hexdigest() == TARGET, 'Linux #115 target')
    print('TARGET', TARGET)
    if args.sources:
        sources()
    names = ['records.json', 'trials.json', 'children.json']
    if args.objects:
        generated = generate(target)
        compare(target, *generated[:2])
        for name, rows in zip(names, generated, strict=True):
            text = '[\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows) + '\n]\n'
            if args.record:
                (HERE / name).write_text(text, encoding="utf-8")
            require((HERE / name).read_text(encoding="utf-8") == text, 'compiler replay changed ' + name)
        print('PASS compiler object search and linked ELF replay')
    selected, trials, children = (json.loads((HERE / name).read_text(encoding="utf-8")) for name in names)
    compare(target, selected, trials)
    combined(target, selected)
    linked.diagnostic(target, selected, children)
    if args.self_test:
        controls(target, selected, trials)


if __name__ == '__main__':
    main()
