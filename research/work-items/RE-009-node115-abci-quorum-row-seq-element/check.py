"""Rebuild the qrs sequence element writer and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

CLOSURE = "try_for_each4call28"
EXPECTED = {
    0x2292C50: (CLOSURE, "element writer of Vec<(u64, row)>, field qrs of the quorum wrapper"),
    0x22933B0: (CLOSURE, "element writer of Vec<(u64, row)>, field qrs of the quorum wrapper"),
    0x41C7230: (CLOSURE, "element writer of Vec<(u64, row)>, second unit"),
    0x41C8200: (CLOSURE, "element writer of Vec<(u64, row)>, second unit"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
