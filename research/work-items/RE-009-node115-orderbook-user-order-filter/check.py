"""Rebuild the filtered per-user order iterator and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

NEXT = "flatten..FlatMap"
COLLECT = "spec_from_iter_nested..SpecFromIterNested"
EXPECTED = {
    0x22B4EB0: (NEXT, "next of the filtered (user, key) iterator"),
    0x22B5530: (NEXT, "next of the filtered (user, key) iterator"),
    0x5ACEC10: (NEXT, "next of the filtered (user, key) iterator"),
    0x5ACF070: (NEXT, "next of the filtered (user, key) iterator"),
    0x236D7F0: (COLLECT, "collect of the filtered (user, key) iterator"),
    0x2370B00: (COLLECT, "collect of the filtered (user, key) iterator"),
    0x5B90730: (COLLECT, "collect of the filtered (user, key) iterator"),
    0x5B918F0: (COLLECT, "collect of the filtered (user, key) iterator"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
