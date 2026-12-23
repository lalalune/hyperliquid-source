"""Rebuild the Locus msc field writer (rmp-serde serialize_field under the constant key msc) and compare it with node 115.
Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

F = "serialize_field"
EXPECTED = {
    0x5677A50: (F, "Locus field msc {apw: f64 newtype, ape: bool, tse: bool, mts: u64, nts: u64, uts: L1Map with 32-byte rows, "
                   "scri: bool newtype} under the constant key msc, owned Vec<u8> writer"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
