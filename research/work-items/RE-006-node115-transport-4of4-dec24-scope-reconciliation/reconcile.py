#!/usr/bin/env python3
"""Transport function counts of node #115: reconcile.py [--live | --write] (see scope.py)"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scope  # noqa: E402

mapped = {int(r['start'], 16): int(r['size'])
          for r in scope.table(scope.WI / 'RE-012-node115-transport-mapped-inventory/inventory.tsv')}
counted = {int(r['start_va'], 16): int(r['bytes'])
           for r in scope.table(scope.WI / 'RE-012-node115-transport-function-inventory/inventory.tsv')}

if __name__ == '__main__':
    sys.exit(scope.main(HERE, 'transport', mapped, counted))
