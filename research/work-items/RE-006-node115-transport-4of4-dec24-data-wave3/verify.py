#!/usr/bin/env python3
"""Third wave of data named by transport functions of node #115: verify.py [--self-test] [--rebuild] [--write]

The checker is data.py of RE-006-node115-transport-4of4-dec24-data-wave1; vendored crates are compiled under the folder
that #115 names, as in RE-006-node115-transport-4of4-dec24-data-wave2.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402

ID = 'node115-transport-4of4-data-wave3'
SHARD = 'research/data-windows/fp-transport-4of4-dec24-data-wave3.json'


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
    'shared-encode': (crate(HERE / 'harness/shared-encode'), '.*',
        (0x26b00b0, 0x2700cc0, 0x2701050, 0x27013e0, 0x2701770, 0x5860f30, 0x58610b0, 0x5861230, 0x58613b0,
         0x5861530, 0x58616b0, 0x5861830, 0x58619b0, 0x5861b30, 0x5861cb0)),
    'b-write-sampling': (crate(HERE / 'harness/b-write-sampling'), '.*', (0x4784750,)),
    'visitor-placement': (crate(HERE / 'harness/visitor-placement'), '.*', (0x2a8e070,)),
    'receive-select': (crate(HERE / 'harness/receive-select'), '.*', (0x2ced6b0,)),
    'rate-reload': (crate(HERE / 'harness/rate-reload'), '.*', (0x57d32a0,)),
    'elf-rmp-struct-readers': (crate(HERE / 'harness/elf-rmp-struct-readers'), '.*', (0x4bd33e0,)),
    'observer': (crate(HERE.parent / 'RE-006-i3911-transport-dec24-observer-constructor/source'), '.*', (0x1548bb0,)),
}


def dependency(row):
    """A panic text of chrono, and the empty table of a new std HashMap. The rest is of net_utils or its types."""
    if 'NaiveDateTime' in row['text']:
        return 'vendored-crates'
    return 'rust-std' if row['names'] == ['.rodata.cst16'] else None


if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'transport', SHARD, ID, HARNESSES, dependency))
