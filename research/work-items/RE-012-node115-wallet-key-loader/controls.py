#!/usr/bin/env python3
"""Negative controls: rebuild the probe with one change each and report the result.

Usage: controls.py OUTPUT_DIRECTORY. Runs build.sh once, then edits the copied
probe in place, rebuilds and calls rebuild.py --trial. The captured node binary
is only read.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

PACKET = Path(__file__).resolve().parent
NODE, BASE, ECORE = 'probe/node/src/hl_node.rs', 'probe/base/src/lib.rs', 'probe/ecore/src/lib.rs'
# name: (file, old text, new text)
VARIANTS = {
    'baseline': None,
    'address helper cannot unwind': (ECORE, '    if black_box(pubkey.inner.infinity) == 7 {\n        panic!("bad point");\n    }\n', ''),
    'generic key parser called from base': (BASE, 'from_bytes(&key.0).map_err', 'signing_key_from_bytes(&key.0).map_err'),
    'second anyhow message has the same length': (BASE, 'anyhow!("another error")', 'anyhow!("other error")'),
    'key string dropped before the wallet is built': (
        NODE, '    let key = key.expect("no wallet key provided");\n    let key = H256::from_str(&key)',
        '    let key = H256::from_str(&key.expect("no wallet key provided"))'),
}


def main():
    out = Path(sys.argv[1]).resolve()
    subprocess.run(['bash', str(PACKET / 'build.sh'), str(out)], check=True, capture_output=True)
    env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(out / 'target'))
    for name, change in VARIANTS.items():
        if change:
            path = out / change[0]
            text = (PACKET / change[0]).read_text()
            assert text.count(change[1]) == 1, name
            path.write_text(text.replace(change[1], change[2]))
            subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked'], cwd=out / 'probe',
                           env=env, check=True, capture_output=True)
        result = subprocess.run([sys.executable, str(PACKET / 'rebuild.py'), '--trial', str(out), '--trial-only'],
                                check=True, capture_output=True, text=True).stdout.strip()
        print(f'{name}: {result}')
        if change:
            (out / change[0]).write_text((PACKET / change[0]).read_text())
    print(json.dumps({'variants': len(VARIANTS)}))


if __name__ == '__main__':
    main()
