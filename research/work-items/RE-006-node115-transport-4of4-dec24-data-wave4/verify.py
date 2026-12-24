#!/usr/bin/env python3
"""Fourth wave of data named by transport functions of node #115: verify.py [--self-test] [--rebuild] [--write]

The checker is data.py of RE-006-node115-transport-4of4-dec24-data-wave1; vendored crates are compiled under the folder
that #115 names, as in RE-006-node115-transport-4of4-dec24-data-wave2.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402

ID = 'node115-transport-4of4-data-wave4'
SHARD = 'research/data-windows/fp-transport-4of4-dec24-data-wave4.json'


def wave2():
    """verify.py of the second transport wave, for its crate()."""
    import importlib.util
    path = HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave2/verify.py'
    spec = importlib.util.spec_from_file_location('data_wave2', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


crate = wave2().crate
HARNESSES = {
    'frame-poll': (crate(HERE.parent / 'RE-006-i3911-transport-dec24-frame-poll/source'), '.*', (0x5ab4390,)),
    'listener-frame-poll': (crate(HERE.parent / 'RE-006-i3911-transport-dec24-listener-frame-poll/source'), '.*',
                            (0x2b788e0,)),
}


def dependency(row):
    return None


if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'transport', SHARD, ID, HARNESSES, dependency))
