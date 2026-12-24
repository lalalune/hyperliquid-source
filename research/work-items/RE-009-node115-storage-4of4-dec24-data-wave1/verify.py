#!/usr/bin/env python3
"""Data named by storage functions of node #115: verify.py [--self-test] [--rebuild] [--write]

The checker is data.py of RE-006-node115-transport-4of4-dec24-data-wave1.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402

ID = 'node115-storage-4of4-data'
SHARD = 'research/data-windows/fp-storage-4of4-dec24-data-wave1.json'
PACKET = data.closure.WI / 'RE-009-i3910-evm-hub-owners'
WINDOWS = (0x16961b0, 0x1696db0, 0x57c42d0)
HARNESSES = {'evm-hub-owners': (lambda out, env: [data.closure.cargo(PACKET, out, env)], '.*', WINDOWS)}


def dependency(row):
    """core::fmt::Error belongs to core, as does the panic text of ToString."""
    text = ' '.join([row['text'], *row['names']])
    return 'rust-alloc' if 'a Display implementation returned' in text else 'rust-core' if '5Error' in text else None


if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'storage', SHARD, ID, HARNESSES, dependency))
