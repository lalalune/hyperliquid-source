#!/usr/bin/env python3
"""Unwind records of the nine transport windows of node #115 that had no compared record.

  verify.py [--self-test] [--rebuild] [--write]     (see closure.py; --rebuild takes about a minute)
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import closure  # noqa: E402

WINDOWS = {0x2a9dcd0: 'accept', 0x2aaece0: 'request-polls', 0x2ae0100: 'request-polls', 0x2b69d20: 'request-polls',
           0x2c8a330: 'request-polls', 0x2cb1eb0: 'request-polls', 0x4761d30: 'alert', 0x5a6a640: 'request-inlined',
           0x5b270c0: 'connect'}


def crate(name):
    return lambda out, env: [closure.cargo(HERE / name, out, env)]


def alert(out, env):
    """The config probe is already registry-free: same profile and features, objects kept by the linker."""
    folder = closure.WI / 'RE-002-node115-config-median-user-state-readers/harness'
    env = dict(env, RUSTFLAGS='-Csymbol-mangling-version=v0')
    return [closure.cargo(folder, out, env, '-p', 'config_probe', '--features', 'alert')]


HARNESSES = {name: crate(name) for name in ('accept', 'connect', 'request-polls', 'request-inlined')}
HARNESSES['alert'] = alert

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'transport', WINDOWS, HARNESSES))
