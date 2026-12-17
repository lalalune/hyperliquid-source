"""Rebuild the collection state writers and compare them with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

WRITER = "2fu11write_value17h"
NAMED = "9rmp_serde6encode11write_named17h"
MAP = "app..SmallMap"
EXPECTED = {
    0x26A4290: (WRITER, "write_value of (u64, &&map), 80-byte rows"),
    0x26A5890: (WRITER, "write_value of (u64, &&map), 96-byte rows"),
    0x26A5F70: (WRITER, "write_value of (u64, &&map), 96-byte rows"),
    0x26A4970: (WRITER, "write_value of &map, 80-byte rows"),
    0x26A5100: (WRITER, "write_value of &map, 96-byte rows"),
    0x26A6650: (WRITER, "write_value of &map, 96-byte rows"),
    0x2299B30: (NAMED, "rmp_serde write_named of (u64, &&map), 96-byte rows"),
    0x2299E60: (NAMED, "rmp_serde write_named of (u64, &&map), 96-byte rows"),
    0x229A190: (NAMED, "rmp_serde write_named of (u64, &&map), 80-byte rows"),
    0x4DA9A30: (MAP, "Serialize for map"),
    0x4DAA150: (MAP, "Serialize for map"),
    0x4DA94E0: (MAP, "Serialize for map"),
    0x25829A0: ("10serde_core3ser10Serializer11collect_seq17h", "collect_seq of u64 into compact JSON"),
    0x50F0690: ("drop_in_place$LT$rmp_serde..encode..Error", "drop glue of rmp_serde encode::Error"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
