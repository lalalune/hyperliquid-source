#!/usr/bin/env python3
"""Storage function counts of node #115: reconcile.py [--live | --write] (scope.py of the transport packet)"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-scope-reconciliation'))
import scope  # noqa: E402

mapped = {int(r['start'], 16): int(r['size'])
          for r in scope.table(scope.WI / 'RE-009-node115-storage-mapped-inventory/inventory.tsv')}
counted = {int(r['start_va'], 16): int(r['size'])
           for r in scope.table(scope.WI / 'RE-009-i3910-storage-function-inventory/inventory.tsv')
           if r['set'] in ('A', 'B', 'C')}

if __name__ == '__main__':
    sys.exit(scope.main(HERE, 'storage', mapped, counted))
