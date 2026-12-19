#!/usr/bin/env python3
"""Mutation controls for src/node-runtime/tests/startup_ip_warnings.rs.

Runs the test target once unchanged, then once per control. A control replaces one anchor in
src/node-runtime/src/local_abci_state.rs and must make the replay fail. The original file text is
written back in a finally block whatever the outcome, and its digest is checked afterwards.

    CARGO_TARGET_DIR=work/target python3 research/work-items/RE-012-node115-startup-ip-warnings/model_controls.py
"""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CRATE = ROOT / 'src/node-runtime'
SOURCE = CRATE / 'src/local_abci_state.rs'
REPLAY = 'lines_match_the_interpreted_templates'
COMMAND = ['cargo', '+1.95.0', 'test', '--locked', '--offline', '--manifest-path', str(CRATE / 'Cargo.toml'),
           '--test', 'startup_ip_warnings']
LIST = '        LimitedDisplay(root_node_ips),\n'
CONTROLS = [
    ('root list without the byte budget', LIST, '        root_node_ips,\n'),
    ('root list sorted before printing', LIST,
     '        LimitedDisplay({ let mut v = root_node_ips.to_vec(); v.sort(); v }),\n'),
    ('root line ends with one newline', '[root_node_ips: {:?}]\\n\\n",', '[root_node_ips: {:?}]\\n",'),
    ('validator message without its last letter', 'format_args!("using validator node ips")',
     'format_args!("using validator node ip")'),
]


def run():
    done = subprocess.run(COMMAND, cwd=ROOT, capture_output=True, text=True)
    results = dict(re.findall(r'^test (\w+) \.\.\. (ok|FAILED)$', done.stdout, re.M))
    if set(results) != {REPLAY}:
        print(done.stdout[-2000:], done.stderr[-4000:])
        sys.exit(f'FAIL: test target did not report {REPLAY} (exit {done.returncode})')
    return results[REPLAY] == 'FAILED'


def main():
    if run():
        sys.exit('FAIL: unchanged model fails the replay')
    print('baseline: 1 passed')
    for name, anchor, mutant in CONTROLS:
        original = SOURCE.read_bytes()
        text = original.decode()
        if text.count(anchor) != 1:
            sys.exit(f'FAIL: {name}: anchor occurs {text.count(anchor)} times')
        try:
            SOURCE.write_text(text.replace(anchor, mutant))
            failed = run()
        finally:
            SOURCE.write_bytes(original)
        if hashlib.sha256(SOURCE.read_bytes()).digest() != hashlib.sha256(original).digest():
            sys.exit('FAIL: local_abci_state.rs was not restored')
        if not failed:
            sys.exit(f'FAIL: {name}: the replay still passes')
        print(f'control rejected: {name}: {REPLAY} failed')
    print(f'VERIFIED: {len(CONTROLS)} model mutations each fail the replay; source restored')


if __name__ == '__main__':
    main()
