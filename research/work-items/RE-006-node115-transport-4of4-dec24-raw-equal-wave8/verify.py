#!/usr/bin/env python3
"""Blind placement of 17 transport windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in units.py; build, records and command line are those of raw_equal.py of the first transport wave.
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import units  # noqa: E402

closure = units.raw_equal.closure

ADDRESS = (0x24b8a80, 0x2afce10, 0x2cc9a70, 0x2e220e0, 0x5a8b000, 0x26a0fe0, 0x5a2d200)
SENDERS = (0x1c54130, 0x22fa5f0, 0x2428dc0, 0x24aa600, 0x26a8640, 0x2775670, 0x2a94a40, 0x2dd8a20)
# (part of the compiled symbol, function that another packet identified, windows, must it have the compiled size?)
units.STATED[:] = [
    ('Arc$LT$T$C$A$GT$9drop_slow', 0x5a8c3e0, SENDERS, False), ('Arc$LT$T$C$A$GT$9drop_slow', 0x5a8c0f0, SENDERS, True),
    ('10dying_next', 0x51dda90, (0x4f33bb0,), False)]


def packet(name):
    """HARNESSES of an unwind packet."""
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), HERE.parent / name / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.HARNESSES


def address(out, env):
    """harness/: the address type, its formatters in four codegen units, and a program that links them."""
    crates = []
    for name in ('base', 'probe', 'main'):
        kind = ['--crate-type=rlib', '-Clinker-plugin-lto'] if name != 'main' else \
            ['--crate-type=bin', '--crate-name=app', '-Clto=thin', '-Csave-temps',
             '-Clink-arg=-Wl,--unresolved-symbols=ignore-all']
        closure.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
                     '-Ccodegen-units=4', '-L', str(out), '--out-dir', str(out), *kind, *crates,
                     str(HERE / f'harness/{name}.rs')], env, out)
        crates += ['--extern', f'{name}={out}/lib{name}.rlib']
    return [out]


def crate(name, *words):
    path = (HERE.parent / name).resolve()
    return lambda out, env: [closure.cargo(path, out, dict(env, RUSTFLAGS='-C save-temps'), *words)]


SECOND = packet('RE-006-node115-transport-4of4-dec24-unwind-wave2')
HARNESSES = {
    'address': (address, 'app'), 'lock-drop': (SECOND['lock-drop'], 'rw_tracking'),
    'senders': (crate('RE-012-node115-channel-forwarder-workers/probe', '--features', 'hl/workers'), 'hl'),
    'abci-decode': (crate('RE-012-node115-transport-abci-decode'), 'abci_decode')}
WINDOWS = {**dict.fromkeys(ADDRESS, ('address', None, None)), **dict.fromkeys(SENDERS, ('senders', None, None)),
           0x567bc40: ('lock-drop', None, None), 0x4f33bb0: ('abci-decode', None, None)}

if __name__ == '__main__':
    sys.exit(units.raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
