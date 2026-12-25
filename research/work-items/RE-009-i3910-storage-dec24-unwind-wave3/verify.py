#!/usr/bin/env python3
"""Unwind records of the storage windows 0x29b0880, 0x4524660 and 0x4e33ef0 of node #115.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WINDOWS = {0x29b0880: 'join-error', 0x4524660: 'evm-open', 0x4e33ef0: 'core-hub'}


def crate(root, **more):
    return lambda out, env: [closure.cargo(root, out, dict(env, **more))]


HARNESSES = {
    # The root and the inlining threshold of the second storage wave, where it gives 0x2c7f720.
    'join-error': crate(HERE.parent / 'RE-009-node115-storage-4of4-dec24-unwind-wave2/harness/join-error',
                        RUSTFLAGS='-Cllvm-args=-inline-cold-callsite-threshold=100'),
    # weight.sh of each source packet sets one LLVM branch weight for one crate.
    'evm-open': crate(HERE / 'harness/evm-open',
                      RUSTC_WRAPPER=str(HERE.parent / 'RE-009-node115-evm-open/weight.sh')),
    'core-hub': crate(HERE / 'harness/core-hub',
                      RUSTC_WRAPPER=str(HERE.parent / 'RE-009-node115-core-hub/weight.sh'))}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'storage', WINDOWS, HARNESSES))
