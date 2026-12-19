"""Rebuild the L1Map field writers (key h) and compare them with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

F = "serialize_field"
OWNED = "L1Map<u64, 32-byte value> under the constant key h, owned Vec<u8> writer"
BORROWED = "L1Map<u64, 32-byte value> under the constant key h, &mut FallibleWriter writer"
EXPECTED = {
    0x293FF10: (F, OWNED),
    0x3D318D0: (F, OWNED),
    0x5AAF780: (F, OWNED),
    0x293FCB0: (F, BORROWED),
    0x3D30C60: (F, BORROWED),
    0x5AAEED0: (F, BORROWED),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
