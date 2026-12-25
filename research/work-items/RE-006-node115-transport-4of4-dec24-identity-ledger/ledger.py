#!/usr/bin/env python3
"""The identity ledger of transport: ledger.py [--write] [--live]. Method: ledger.py of the storage packet."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-009-node115-storage-4of4-dec24-identity-ledger/ledger.py'
spec = importlib.util.spec_from_file_location('storage_ledger', BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

if __name__ == '__main__':
    base.main(HERE, 'transport', [f'RE-006-node115-transport-4of4-dec24-raw-equal-wave{n}' for n in range(1, 11)])
