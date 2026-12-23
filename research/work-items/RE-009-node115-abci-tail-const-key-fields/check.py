"""Rebuild two constant-key field writers (usdc_ntl_scale, moh) and compare them with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

F = "serialize_field"
EXPECTED = {
    0x282F5D0: (F, "value written as a two-element array (f64, constant 0) under the constant key usdc_ntl_scale, &mut writer"),
    0x5B6B930: (F, "value written as a two-element array (f64, constant 0) under the constant key usdc_ntl_scale, &mut writer"),
    0x282FCA0: (F, "out-of-line value serializer tail-called after the constant key moh, owned Vec<u8> writer"),
    0x5B6BCF0: (F, "out-of-line value serializer tail-called after the constant key moh, owned Vec<u8> writer"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
