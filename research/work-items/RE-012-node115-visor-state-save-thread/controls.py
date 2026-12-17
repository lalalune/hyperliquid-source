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
NODE, BASE = 'probe/node/src/node.rs', 'probe/base/src/lib.rs'
# name: (file, old text, new text)
VARIANTS = {
    'baseline': None,
    'public generic wrapper': (NODE, 'fn write_data<T>', 'pub fn write_data<T>'),
    'shared state drop cannot unwind': (NODE, 'unsafe { opaque(self.0.as_ptr() as *const u8) };', 'black_box(&self.0);'),
    'liner drop has one caller': (NODE, '    let mut liner = DailyLiner::new("other");\n    write_line(&mut liner, &state);\n', ''),
    'liner is 0xb8 bytes': (BASE, 'pub words: [u64; 8]', 'pub words: [u64; 9]'),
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
            path.write_text(text.replace(change[1], change[2]).replace('[0; 8]', '[0; 9]' if '9]' in change[2] else '[0; 8]'))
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
