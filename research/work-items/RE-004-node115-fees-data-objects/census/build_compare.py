#!/usr/bin/env python3
"""Rebuild the harnesses behind compared fees windows and run RE-002's data comparison on each (issue 3913).

Scope: the fees-exclusive data objects that RE-002's objects.tsv.xz lists with 0 equal bytes. RE-002 compared only the
harnesses in its harnesses.txt; the builds below are the ones that produced the compared fees serializers, expecting
functions, Debug formatters and the daily_fee_sweep pair. The builder and location sub-packets are rerun through their own
build_compare.py. Writes results.json. Needs rustc/cargo 1.95.0 and the offline cargo cache. The node is only read.
"""
import json
import lzma
import os
import pickle
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
WORK = ROOT / 'work' / 'RE-004-node115-fees-data-census'
RE002 = ROOT / 'research/work-items/RE-002-node115-data-objects'
PICKLES = ROOT / 'work/RE-002-node115-data-objects/compare'
WI = 'research/work-items/'
TRIPLE = ['--target', 'x86_64-unknown-linux-gnu']
BUILDS = [
    ('ser1', 'cargo', WI + 'RE-001-node115-first-party-serialize-census/harness/Cargo.toml', TRIPLE),
    ('ser2', 'cargo', WI + 'RE-001-node115-first-party-serialize-wave2-census/harness/Cargo.toml', TRIPLE),
    ('ser3', 'cargo', WI + 'RE-001-node115-first-party-serialize-wave3-census/harness/Cargo.toml', TRIPLE),
    ('ser4', 'cargo', WI + 'RE-001-node115-first-party-serialize-wave4-census/harness/Cargo.toml', TRIPLE),
    ('serde2', 'cargo', WI + 'RE-001-node115-first-party-serde-wave2-census/harness/Cargo.toml', TRIPLE),
    ('solvency', 'cargo', WI + 'RE-004-node115-solvency-byte-match/Cargo.toml', []),
    ('sweep', 'cargo', WI + 'RE-004-node115-daily-fee-sweep-twins/Cargo.toml', []),
    ('rmp-w1', 'rustc', WI + 'RE-004-i3913-fees-rmp-serializers-wave1/fees_rmp_serializers_wave1.rs',
     ['--crate-type=lib', '--crate-name=fees_rmp_w1', '-C', 'opt-level=3', '-C', 'overflow-checks=true',
      '-C', 'codegen-units=1', '--emit=obj']),
    ('stream-e1', 'rustc', WI + 'RE-004-node115-stream-e1-byte-matches/lib.rs',
     ['--crate-type=rlib', '--crate-name=stream_e1_byte_matches', '-C', 'opt-level=3', '-C', 'overflow-checks=yes',
      '--emit=obj']),
    ('debug-w1', 'rustc-lto', WI + 'RE-004-node115-fees-data-objects/harness/main.rs',
     ['--crate-name', 'fp_debug_w1', '-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', 'lto=thin',
      '-C', 'save-temps']),
]
SUBPACKETS = [('builders', ['fees-builder-vtables-split', 'fees-builder-vtables-single']),
              ('locations', ['fees-locations-exact', 'fees-locations-cap', 'fees-locations-slice'])]
RANK = {'equal': 0, 'callee': 1, 'open': 2, 'different': 3}


def scope():
    rows = [line.rstrip('\n').split('\t') for line in lzma.open(RE002 / 'objects.tsv.xz', 'rt')]
    return {int(a, 16): (int(s), k) for a, s, k, e, o in rows if o == 'fees' and int(e) < int(s)}


def compare(tag, objs):
    out = subprocess.run([sys.executable, '-B', 'compare.py', tag, str(objs)], cwd=RE002, check=True,
                         capture_output=True, text=True).stdout.strip().splitlines()[-1]
    print(out)
    return json.loads(out)


def build(tag, kind, path, args):
    out = WORK / tag
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    if kind == 'cargo':
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(out / 'target'), CARGO_INCREMENTAL='0')
        subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', *args,
                        '--manifest-path', str(ROOT / path)], cwd=ROOT, env=env, check=True)
        objs = out / 'target' / ('x86_64-unknown-linux-gnu' if args else '') / 'release/deps'
    elif kind == 'rustc':
        objs = out / 'objects'
        objs.mkdir()
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', *args, '-o', str(objs / (tag + '.o')), str(ROOT / path)],
                       check=True)
    else:
        b, objs = out / 'build', out / 'objects'
        b.mkdir()
        objs.mkdir()
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', *args, str(ROOT / path), '-o', str(b / 'fp')], cwd=b,
                       check=True)
        for f in sorted(b.glob('*.rcgu.o')):
            shutil.copy(f, objs / f.name)
    return compare('fees-census-' + tag, objs)


def verdicts(tag, objs):
    d = pickle.loads((PICKLES / (tag + '.pickle')).read_bytes())
    got = {}
    for (va, size), row in d['ranges'].items():
        for a, (s, _) in objs.items():
            if a <= va < a + s or va <= a < va + size:
                old = got.get(a)
                if old is None or RANK.get(row[0], 9) < RANK.get(old, 9):
                    got[a] = row[0]
    return got


def main():
    objs = scope()
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    summaries, per = {}, {}
    for tag, kind, path, args in BUILDS:
        summaries[tag] = {'source': path, 'kind': kind, 'summary': build(tag, kind, path, args)}
        per['fees-census-' + tag] = verdicts('fees-census-' + tag, objs)
    for sub, tags in SUBPACKETS:
        subprocess.run([sys.executable, '-B', str(HERE.parent / sub / 'build_compare.py')], cwd=ROOT, check=True)
        for t in tags:
            per[t] = verdicts(t, objs)
    rows = {}
    for a, (size, kind) in sorted(objs.items()):
        seen = {t: v[a] for t, v in per.items() if a in v}
        best = min(seen.values(), key=lambda v: RANK.get(v, 9), default='not reached by a paired function')
        row = {'size': size, 'kind': kind, 'verdict': best, 'builds': seen}
        if kind.startswith('text'):
            row['text'] = node[a:a + size].decode()
        rows['0x%x' % a] = row
    eq = [r for r in rows.values() if r['verdict'] == 'equal']
    result = {'scope': 'fees-exclusive objects with 0 equal bytes in RE-002 objects.tsv.xz',
              'objects': len(rows), 'bytes': sum(r['size'] for r in rows.values()),
              'equal_objects': len(eq), 'equal_bytes': sum(r['size'] for r in eq),
              'builds': summaries, 'rows': rows}
    (HERE / 'results.json').write_text(json.dumps(result, indent=1, sort_keys=True) + '\n')
    print(f"{result['equal_objects']} of {result['objects']} objects equal, {result['equal_bytes']} of {result['bytes']} bytes")


if __name__ == '__main__':
    main()
