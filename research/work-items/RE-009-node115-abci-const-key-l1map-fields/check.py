"""Rebuild two constant-key L1Map field writers and compare them with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

F = "serialize_field"
EXPECTED = {
    0x282FE40: (F, "L1Map value with 32-byte rows under the constant key tokenToState, owned Vec<u8> writer"),
    0x293E980: (F, "L1Map value with 16-byte rows under the constant key wo, &mut FallibleWriter writer"),
    0x3D35250: (F, "L1Map value with 16-byte rows under the constant key wo, &mut FallibleWriter writer"),
    0x5AAFD00: (F, "L1Map value with 16-byte rows under the constant key wo, &mut FallibleWriter writer"),
    0x293EFB0: (F, "L1Map value with 16-byte rows under the constant key wo, owned Vec<u8> writer"),
    0x3D307E0: (F, "L1Map value with 16-byte rows under the constant key wo, owned Vec<u8> writer"),
    0x5AAE4A0: (F, "L1Map value with 16-byte rows under the constant key wo, owned Vec<u8> writer"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
