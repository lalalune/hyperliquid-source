#!/usr/bin/env python3
"""RE-001 node 115: FDE residual ledger, snapshot 3 (separate directory).

Runs the unchanged classifier of ../RE-001-node115-fde-residual-ledger/ledger.py with its output
directory set to this packet, so the snapshot-2 files that nine other packets pin stay as they are.
Same flags as ledger.py: no flag recomputes and compares byte for byte (shallow clones fall back
to the committed registry-projection.tsv); --write --registry-commit C regenerates."""
import importlib.util, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "fde_residual_ledger", HERE.parent / "RE-001-node115-fde-residual-ledger" / "ledger.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)
ledger.HERE = HERE
ledger.PROJECTION = HERE / "registry-projection.tsv"
if __name__ == "__main__":
    ledger.main()
