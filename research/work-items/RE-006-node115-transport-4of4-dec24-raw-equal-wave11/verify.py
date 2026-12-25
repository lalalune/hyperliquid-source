#!/usr/bin/env python3
"""Blind placement of the transport window 0x480c6f0 of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in units.py of the eighth wave; build, records and command line are those of raw_equal.py of the
first transport wave.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path.insert(0, str(WI / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave8'))
import units  # noqa: E402

raw_equal = units.raw_equal
CRATE = WI / 'RE-006-node115-transport-4of4-dec24-data-wave3/harness/elf-rmp-struct-readers'


def readers(out, env):
    return [raw_equal.closure.cargo(CRATE, out, dict(env, RUSTFLAGS='-Csave-temps'))]


def controls(node, rows, bodies):
    """The controls that all waves share, and one wrong bit in each placed field."""
    units.known.inherited(node, rows, bodies)
    for i, f in enumerate(rows[0]['fields']):
        row = raw_equal.copy.deepcopy(rows[0])
        row['fields'][i]['value'] ^= 1
        raw_equal.reject(f"value bit of the {f['rule']} field at +{f['offset']}", node, row, bodies[0])


raw_equal.controls = controls
HARNESSES = {'readers': (readers, 'rmp_struct_readers')}
WINDOWS = {0x480c6f0: ('readers', None, None)}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
