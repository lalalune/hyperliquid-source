#!/usr/bin/env python3
"""Blind placement of 4 transport windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in units.py of the eighth wave; build, records and command line are those of raw_equal.py of the
first transport wave.
"""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path.insert(0, str(WI / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave8'))
import units  # noqa: E402

raw_equal = units.raw_equal
closure = raw_equal.closure
# (part of the compiled symbol, function that another packet identified, windows, must it have the compiled size?)
units.STATED[:] = [
    ('drop_in_place$LT$messages..Task', 0x2c995f0, (0x2ceda40,), False),
    ('drop_in_place$LT$messages..PeerView', 0x2ca03a0, (0x2cedc50,), False),
    ('PollEvented$LT$E$GT$$u20$as$u20$core..ops..drop..Drop', 0x26ead80, (0x2caaf60,), False)]
# The table of named functions of wave 7, and its entry for the drop of a cancelled connect of a socket address.
units.ranges.Placer.NAMES = json.loads((WI / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave7/names.json').read_text())
units.ranges.Placer.INPUTS = {'SocketAddr$GT$..$u7b$$u7b$closure': (0x5a41f10,)}


def harnesses(name):
    """HARNESSES of another packet."""
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), WI / name / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(WI / name))
    spec.loader.exec_module(module)
    return module.HARNESSES


def sends(out, env):
    """The final crate alone gets the flags, as in the source packet and in the third wave."""
    crate = WI / 'RE-006-i3911-transport-dec24-metered-sends/source'
    closure.require('registry+' not in (crate / 'Cargo.lock').read_text(), f'{crate}: registry source in Cargo.lock')
    closure.run(['cargo', '+1.95.0', 'rustc', f'-j{closure.JOBS}', '--offline', '--locked', '--release', '--bin', 'probe',
                 '--target', closure.TRIPLE, '--manifest-path', crate / 'Cargo.toml', '--', '-Csave-temps',
                 '-Cllvm-args=-inline-threshold=275'], dict(env, CARGO_TARGET_DIR=str(out)))
    return [out / closure.TRIPLE / 'release/deps']


def savep(out, env):
    return [closure.cargo(HERE / 'harness/savep', out, dict(env, RUSTFLAGS='-Csave-temps'))]


def controls(node, rows, bodies):
    """The controls of the earlier waves, and for each rule of the eighth wave that is used a wrong value and reason."""
    units.known.inherited(node, rows, bodies)

    def bit(f):
        f['value'] ^= 16

    def reason(f):
        if f['rule'] == 'stated':
            f['symbol'] = 'another function'
        else:
            f['copies'].pop()

    for rule in ('stated', 'follow'):
        i, j = next((i, j) for i, r in enumerate(rows) for j, f in enumerate(r['fields']) if f['rule'] == rule)
        for name, damage in (('value bit', bit), ('reason', reason)):
            row = raw_equal.copy.deepcopy(rows[i])
            damage(row['fields'][j])
            raw_equal.reject(f'{rule}: {name}', node, row, bodies[i])


raw_equal.controls = controls
HARNESSES = {'sends': (sends, 'probe'), 'savep': (savep, 'savep'),
             'request-inlined': (harnesses('RE-006-node115-transport-unwind-closure-dec24')['request-inlined'], 'h')}
# The third entry selects the closure with this message; the reader of the harness has one with the same code.
WINDOWS = {0x2ceda40: ('sends', None, None), 0x2cedc50: ('sends', None, None), 0x2caaf60: ('request-inlined', None, None),
           0x4773ef0: ('savep', None, b'\x06savep ')}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
