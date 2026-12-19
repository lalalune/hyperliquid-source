#!/usr/bin/env python3
"""Mutation controls for src/node-runtime/tests/startup_root_entries.rs.

Runs the test target once unchanged, then once per control. A control replaces one model expression
in place and must make exactly the named tests fail. The original file text is written back in a
finally block whatever the outcome, and its digest is checked afterwards.

    CARGO_TARGET_DIR=work/target python3 research/work-items/RE-012-node115-startup-root-entry-type/model_controls.py
"""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CRATE = ROOT / 'src/node-runtime'
CONFIG = CRATE / 'src/gossip_config.rs'
STATE = CRATE / 'src/local_abci_state.rs'
STARTUP = CRATE / 'src/gossip_config/startup.rs'
EXPLICIT = 'explicit_roots_move_into_the_configuration_unchanged'
COPIES = 'root_arm_and_stale_handoff_make_exact_length_copies'
VALIDATORS = 'validator_lists_move_without_a_copy'
STALE = 'stale_validator_plan_is_copied_at_exact_length'
TESTS = {EXPLICIT, COPIES, VALIDATORS, STALE}
COMMAND = ['cargo', '+1.95.0', 'test', '--locked', '--offline', '--manifest-path', str(CRATE / 'Cargo.toml'),
           '--test', 'startup_root_entries']
CONTROLS = [
    ('for_roots copies the explicit roots', CONFIG,
     'root_node_ips: root_node_ips.into_iter().map(RootNodeIp::Ip).collect(),',
     'root_node_ips: root_node_ips.iter().map(|&ip| RootNodeIp::Ip(ip)).collect(),',
     {EXPLICIT, VALIDATORS}),
    ('prepare over-allocates the root copy', STATE,
     'Some(ips) => ips.to_vec(),',
     'Some(ips) => { let mut v = Vec::with_capacity(ips.len() + 1); v.extend_from_slice(ips); v }',
     {COPIES}),
    ('stale handoff reserves extra capacity', STARTUP,
     'peers.clone()\n',
     '{ let mut v = peers.clone(); v.reserve(1); v }\n',
     {COPIES, STALE}),
    ('prepare copies the validator list', STATE,
     'None => validators(),',
     'None => validators().iter().copied().collect(),',
     {VALIDATORS, STALE}),
    # Review finding: a copy that keeps the source capacity matches #115 only when the source capacity
    # already equals its length, as it does for the root arm's 0x2323340 copy.
    ('stale handoff keeps the source capacity', STARTUP,
     'peers.clone()\n',
     '{ let mut v = Vec::with_capacity(peers.capacity()); v.extend_from_slice(peers); v }\n',
     {STALE}),
]


def run():
    done = subprocess.run(COMMAND, cwd=ROOT, capture_output=True, text=True)
    results = dict(re.findall(r'^test (\w+) \.\.\. (ok|FAILED)$', done.stdout, re.M))
    if set(results) != TESTS:
        print(done.stdout[-2000:], done.stderr[-4000:])
        sys.exit(f'FAIL: test target did not report all {len(TESTS)} tests (exit {done.returncode})')
    return {name for name, outcome in results.items() if outcome == 'FAILED'}


def main():
    failed = run()
    if failed:
        sys.exit(f'FAIL: unchanged model fails {sorted(failed)}')
    print(f'baseline: {len(TESTS)} passed')
    for name, path, anchor, mutant, expected in CONTROLS:
        original = path.read_bytes()
        text = original.decode()
        if text.count(anchor) != 1:
            sys.exit(f'FAIL: anchor for {name!r} occurs {text.count(anchor)} times in {path.relative_to(ROOT)}')
        try:
            path.write_text(text.replace(anchor, mutant))
            failed = run()
        finally:
            path.write_bytes(original)
        if hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(original).digest():
            sys.exit(f'FAIL: {path.relative_to(ROOT)} was not restored')
        if failed != expected:
            sys.exit(f'FAIL: {name}: failed {sorted(failed)}, expected {sorted(expected)}')
        print(f'control rejected: {name}: {", ".join(sorted(failed))} failed')
    print(f'VERIFIED: {len(CONTROLS)} model mutations each fail exactly their named tests; sources restored')


if __name__ == '__main__':
    main()
