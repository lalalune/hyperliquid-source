"""Rebuild the L1Map field writer with 16-byte rows (runtime key) and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

F = "serialize_field"
BORROWED = "L1Map value with 16-byte rows, runtime key, &mut FallibleWriter writer"
OWNED = "L1Map value with 16-byte rows, runtime key, owned Vec<u8> writer"
EXPECTED = {
    0x2830600: (F, BORROWED),
    0x44F8CE0: (F, BORROWED),
    0x5B6B7B0: (F, BORROWED),
    0x282FA30: (F, OWNED),
    0x44FA720: (F, OWNED),
    0x5B6C530: (F, OWNED),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
