"""Rebuild the base file reader for AbciStateDe and compare it with node 115. Usage: check.py --out DIR [--write]

The harness is the one of RE-009-node115-abci-config-readers; this packet only adds a fourth value type."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

READER = "2fu14read_from_file17h"
EXPECTED = {
    0x26A3610: (READER, "reader of AbciStateDe (hl-node unit)"),
    0x422E410: (READER, "reader of AbciStateDe (abci unit)"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
