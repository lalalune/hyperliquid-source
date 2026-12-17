"""Rebuild the base file readers and compare them with node 115. Usage: check.py --out DIR [--write]"""
from pathlib import Path

import harness

READER = "2fu14read_from_file17h"
CLOSURE = "2fu14read_from_file28_"
EXPECTED = {
    0x26A3270: (READER, "reader of a 56-byte value (hl-node unit)"),
    0x50DC030: (READER, "reader of a 56-byte value (reload unit)"),
    0x26A3930: (READER, "reader of a 40-byte value (hl-node unit)"),
    0x50DB930: (READER, "reader of a 40-byte value (reload unit)"),
    0x26A3CB0: (READER, "reader of FirewallIps (hl-node unit)"),
    0x50DC3D0: (READER, "reader of FirewallIps (reload unit)"),
    0x26A4020: (CLOSURE, "MessagePack failure closure"),
    0x26A40C0: (CLOSURE, "read failure closure"),
    0x26A4140: (CLOSURE, "read_to_string failure closure"),
    0x26A41C0: (CLOSURE, "JSON failure closure"),
}

if __name__ == "__main__":
    harness.main(Path(__file__).resolve().parent, EXPECTED)
