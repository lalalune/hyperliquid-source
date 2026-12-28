#!/usr/bin/env python3
"""More data named by transport functions of node #115: verify.py [--self-test] [--rebuild] [--write]

The checker is data.py of RE-006-node115-transport-4of4-dec24-data-wave1. New here: vendored crates are compiled under
the folder that the panic locations of #115 name, so that those locations can be compared too.
"""
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402

closure, WI = data.closure, data.closure.WI
ID = 'node115-transport-4of4-data-wave2'
SHARD = 'research/data-windows/fp-transport-4of4-dec24-data-wave2.json'
# Read from the panic location strings of #115; an input of the builds, not a result.
VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor'


def remap(folder):
    """One --remap-path-prefix for each vendored crate that the harness patches in."""
    rows = re.findall(r'^([\w-]+) = \{ path = "([^"]*/vendor/[^"]+)"', (folder / 'Cargo.toml').read_text(encoding="utf-8"), re.M)
    return ' '.join(f'--remap-path-prefix={(folder / path).resolve()}={VENDOR}/{name}' for name, path in rows)


def crate(folder):
    return lambda out, env: [closure.cargo(folder, out, dict(env, RUSTFLAGS=remap(folder)))]


HARNESSES = {
    'greeting-debug': (crate(HERE / 'harness/greeting-debug'), '.*',
                       (0x2b40880, 0x2b415d0, 0x2c7bc50, 0x2c7ca40, 0x2cd3e80, 0x2cd48d0, 0x57d12a0, 0x581ea50,
                        0x5aa85a0, 0x5aa92e0)),
    'lz4-decoder': (crate(HERE / 'harness/lz4-decoder'), '.*', (0x477f8c0,)),
    'alert-decoder': (crate(HERE / 'harness/alert-decoder'), '.*', (0x477ad40,)),
    'body': (crate(HERE / 'harness/body'), '.*', (0x5ab5be0,)),
    'timed': (crate(HERE / 'harness/timed'), '.*', (0x2b7a290,)),
    'client-polls': (crate(WI / 'RE-006-i3911-transport-dec24-tcp-client-polls/source'), '.*',
                     (0x5ab2680, 0x5ab2e60)),
}


def dependency(row):
    """Panic locations and vtables of lz4_flex, serde's own visitors and texts, and one check of core::slice."""
    text = ' '.join([row['text'], *row['names']])
    if row['harness'] == 'lz4-decoder' and row['kind'] == 'pointers' or \
            any(mark in text for mark in ('CompressError', 'serde_core..de..Expected', 'entered unreachable code')):
        return 'vendored-crates'
    return 'rust-core' if 'mid > len' in text else None


if __name__ == '__main__':
    sys.exit(data.main(HERE, 'verify', 'transport', SHARD, ID, HARNESSES, dependency))
