#!/usr/bin/env python3
"""Mutation controls for src/node-runtime/tests/validator_node_ips.rs.

Runs the test target once unchanged, then once per control. A control replaces the body of
validator_node_ips in place and must make exactly the named tests fail. The original file text is
written back in a finally block whatever the outcome, and its digest is checked afterwards.

    CARGO_TARGET_DIR=work/target python3 research/work-items/RE-012-node115-validator-ip-collector/model_controls.py
"""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CRATE = ROOT / 'src/node-runtime'
HOME = CRATE / 'src/home_node.rs'
REPLAY = 'model_matches_the_interpreted_collector'
LOCAL = 'local_chain_has_no_validator_set'
TESTS = {REPLAY, LOCAL}
COMMAND = ['cargo', '+1.95.0', 'test', '--locked', '--offline', '--manifest-path', str(CRATE / 'Cargo.toml'),
           '--test', 'validator_node_ips']
BODY = '    chain_keys(chain).iter().filter_map(|key| ip(key)).collect()\n'
CONTROLS = [
    ('keys walked in descending order',
     '    chain_keys(chain).iter().rev().filter_map(|key| ip(key)).collect()\n', {REPLAY}),
    ('result shrunk to its length',
     '    let mut v: Vec<Ipv4Addr> = chain_keys(chain).iter().filter_map(|key| ip(key)).collect();\n'
     '    v.shrink_to_fit();\n    v\n', {REPLAY}),
    ('capacity 4 reserved before the walk',
     '    let mut v = Vec::with_capacity(4);\n    v.extend(chain_keys(chain).iter().filter_map(|key| ip(key)));\n'
     '    v\n', {REPLAY}),
    ('repeated addresses dropped',
     '    let mut v: Vec<Ipv4Addr> = chain_keys(chain).iter().filter_map(|key| ip(key)).collect();\n'
     '    v.dedup();\n    v\n', {REPLAY}),
]


def run():
    done = subprocess.run(COMMAND, cwd=ROOT, capture_output=True, text=True)
    results = dict(re.findall(r'^test (\w+)(?: - should panic)? \.\.\. (ok|FAILED)$', done.stdout, re.M))
    if set(results) != TESTS:
        print(done.stdout[-2000:], done.stderr[-4000:])
        sys.exit(f'FAIL: test target did not report all {len(TESTS)} tests (exit {done.returncode})')
    return {name for name, outcome in results.items() if outcome == 'FAILED'}


def main():
    failed = run()
    if failed:
        sys.exit(f'FAIL: unchanged model fails {sorted(failed)}')
    print(f'baseline: {len(TESTS)} passed')
    for name, mutant, expected in CONTROLS:
        original = HOME.read_bytes()
        text = original.decode()
        if text.count(BODY) != 1:
            sys.exit(f'FAIL: validator_node_ips body occurs {text.count(BODY)} times')
        try:
            HOME.write_text(text.replace(BODY, mutant))
            failed = run()
        finally:
            HOME.write_bytes(original)
        if hashlib.sha256(HOME.read_bytes()).digest() != hashlib.sha256(original).digest():
            sys.exit('FAIL: home_node.rs was not restored')
        if failed != expected:
            sys.exit(f'FAIL: {name}: failed {sorted(failed)}, expected {sorted(expected)}')
        print(f'control rejected: {name}: {", ".join(sorted(failed))} failed')
    print(f'VERIFIED: {len(CONTROLS)} model mutations each fail exactly their named tests; sources restored')


if __name__ == '__main__':
    main()
