#!/usr/bin/env python3
"""Second wave of data named by storage functions of node #115: verify.py [--self-test] [--rebuild] [--write]

The checker is data.py of RE-006-node115-transport-4of4-dec24-data-wave1; vendored crates are compiled under the folder
that #115 names, as in RE-006-node115-transport-4of4-dec24-data-wave2.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402

ID = 'node115-storage-4of4-data-wave2'
SHARD = 'research/data-windows/fp-storage-4of4-dec24-data-wave2.json'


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
    'restore-mode-dispatch': (crate(HERE / 'harness/restore-mode-dispatch'), '.*', (0x44681e0, 0x44e5d80, 0x5aa7780)),
    'evm-restore-preflight': (crate(HERE / 'harness/evm-restore-preflight'), '.*', (0x38b3830,)),
    'db-shard-guards': (crate(HERE / 'harness/db-shard-guards'), '.*', (0x1696b90, 0x44e5d80, 0x5aa7780)),
    'checkpoint-savep': (crate(HERE / 'harness/checkpoint-savep'), '.*', (0x422f670,)),
}


def dependency(row):
    """The panic text of ToString, the vtable of core::fmt::Error and that of anyhow::Error."""
    text = ' '.join([row['text'], *row['names']])
    if 'a Display implementation returned' in text:
        return 'rust-alloc'
    return 'vendored-crates' if 'anyhow..Error' in text else 'rust-core' if '5Error' in text else None


if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'storage', SHARD, ID, HARNESSES, dependency))
