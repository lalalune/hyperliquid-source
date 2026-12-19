"""Rebuild the pretty-JSON writer of the two-field struct n/m and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

ROLE = "Serialize (serde_json PrettyFormatter) of the struct with fields n (skipped when zero) and m"
EXPECTED = {
    0x2756610: ("NmPair", ROLE),
    0x420BFB0: ("NmPair", ROLE),
    0x5184750: ("NmPair", ROLE),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
