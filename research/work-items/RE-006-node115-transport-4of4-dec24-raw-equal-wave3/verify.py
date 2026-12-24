#!/usr/bin/env python3
"""Blind placement of three channel windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in deep.py of the third storage wave; build, records and command line in raw_equal.py of the first.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave3')]
import deep  # noqa: E402

raw_equal, closure = deep.raw_equal, deep.raw_equal.closure
WI = closure.WI


def metered(out, env):
    """The final crate alone gets the flags, as in the source packet."""
    crate = WI / 'RE-006-i3911-transport-dec24-metered-sends/source'
    closure.require('registry+' not in (crate / 'Cargo.lock').read_text(), f'{crate}: registry source in Cargo.lock')
    closure.run(['cargo', '+1.95.0', 'rustc', f'-j{closure.JOBS}', '--offline', '--locked', '--release', '--bin', 'probe',
                 '--target', closure.TRIPLE, '--manifest-path', crate / 'Cargo.toml', '--', '-Csave-temps',
                 '-Cllvm-args=-inline-threshold=275'], dict(env, CARGO_TARGET_DIR=str(out)))
    return [out / closure.TRIPLE / 'release/deps']


def channel(out, env):
    crate = WI / 'RE-012-node115-channel-forwarder-workers/probe'
    return [closure.cargo(crate, out, dict(env, RUSTFLAGS='-C save-temps'))]


HARNESSES = {'channel': (channel, 'hl'), 'metered': (metered, 'probe')}
WINDOWS = {0x2ced920: ('channel', None, None), 0x2cee110: ('channel', None, None), 0x2cedf60: ('metered', None, None)}
raw_equal.placer.Placer, raw_equal.verdict = deep.Placer, deep.verdict

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
