"""Rebuild drop_in_place for the ABCI batch-runner row column enum and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

T = "drop_in_place$LT$app..Col$GT$"
ROLE = "drop_in_place of a byte-tagged column enum at +0xf0 of a 0x130-byte batch-runner row"
EXPECTED = {
    0x2781F30: (T, ROLE + " (IntoIter drops 0x2825da0, 0x28235c0, runner 0x231b820)"),
    0x2C9F490: (T, ROLE + " (callers 0x2c70fe0, 0x2c9b570)"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
