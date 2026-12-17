"""Rebuild the chained per-user iterators and compare them with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

CHAIN = "iter..adapters..chain..Chain"
COLLECT = "spec_from_iter_nested..SpecFromIterNested"
EXPECTED = {
    0x229BCE0: (CHAIN, "next of the all-users chain"),
    0x229CF20: (CHAIN, "next of the all-users chain"),
    0x5AB8240: (CHAIN, "next of the all-users chain"),
    0x5AB8BD0: (CHAIN, "next of the all-users chain"),
    0x229E160: (CHAIN, "size_hint of the all-users chain"),
    0x5AB9560: (CHAIN, "size_hint of the all-users chain"),
    0x229E7C0: (CHAIN, "size_hint of the one-user chain"),
    0x5B798D0: (COLLECT, "collect of the all-users chain"),
    0x5B86AF0: (COLLECT, "collect of the all-users chain"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
