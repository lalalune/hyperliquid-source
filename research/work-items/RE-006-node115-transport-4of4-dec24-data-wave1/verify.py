#!/usr/bin/env python3
"""Data named by transport functions of node #115: verify.py [--self-test] [--rebuild] [--write]     (see data.py)"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import data  # noqa: E402

closure, WI = data.closure, data.closure.WI
ID = 'node115-transport-4of4-data'
SHARD = 'research/data-windows/fp-transport-4of4-dec24-data-wave1.json'


def packet(name):
    """HARNESSES of another packet's verify.py."""
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), WI / name / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.HARNESSES


def crate(folder):
    return lambda out, env: [closure.cargo(folder, out, env)]


UNWIND = packet('RE-006-node115-transport-unwind-closure-dec24')
WAVE2 = packet('RE-006-node115-transport-4of4-dec24-unwind-wave2')
PLACED = {k: v[0] for k, v in packet('RE-006-node115-transport-4of4-dec24-raw-equal-wave1').items()}
BUILDS = {**UNWIND, **WAVE2, **PLACED, 'async-greeting-1': WAVE2['async-greeting'],
          'blocking-recv': crate(WI / 'RE-012-i3911-b-blocking-recv'),
          'stream-connect': crate(HERE / 'harness/stream-connect'),
          'tcp-reports': crate(HERE / 'harness/tcp-reports')}
# harness -> windows whose rebuilt code is in its objects
WINDOWS = {
    'request-inlined': (0x5a6a640, 0x2600090, 0x5829720, 0x2b780d0, 0x2b79e30, 0x2b7a140),
    'request-polls': (0x2b69d20,), 'connect': (0x5ab3b90,), 'alert': (0x4761d30,), 'chunk-write': (0x5ab6ce0,),
    'ip-config-reader': (0x15041b0, 0x1504280, 0x26a4140, 0x26a40c0, 0x26a4020, 0x47735e0, 0x422eac0, 0x4773910,
                         0x50dd140, 0x50dd570),
    'ip-semaphore': (0x4774c50, 0x47710e0, 0x16eee50, 0x47849c0), 'lz4-timing': (0x47721f0, 0x4770c30),
    'async-greeting-1': (0x5ab25f0, 0x2b7a0b0, 0x5ab3a50), 'stream-connect': (0x2b782e0,),
    'tcp-reports': (0x4781450,), 'lock-profiles': (0x4770c90,), 'lock-drop': (0x4771dc0,),
    'blocking-recv': (0x5ab6df0,)}
HARNESSES = {name: (BUILDS[name], '.*', starts) for name, starts in WINDOWS.items()}


# Data that comes with library code inlined into the window, by its text or by what its pointers name.
LIBRARY = {'rust-core': ('called `Result::unwrap()`', '`Ready` polled after completion'),
           'rust-std': ('3std4sync4once4Once', 'NtNtCsgEmfK2I1SDS_4core3fmt5Debug3fmt'),
           'vendored-crates': ('could not resolve to any address', 'Cannot block the current thread', 'anyhow..Error')}


def dependency(row):
    text = ' '.join([row['text'], *row['names']])
    return next((tag for tag, marks in LIBRARY.items() if any(mark in text for mark in marks)), None)


if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'transport', SHARD, ID, HARNESSES, dependency))
