"""Replay the #115 root help dispatch using static ELF reads."""
import hashlib
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from elf_index import sections
from freeze_snapshot_115 import fixed, read_va, relative_relocations, rip_target

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = 0x46D124


def check(data):
    # Constructor sets bit 7 in the factory's returned app, before copying it.
    fixed(data, 0x564DE37, "4c8dbc2408080000")
    fixed(data, 0x564DE4B, "808c24f009000080")
    # The parser saves App+0x1e8 and reaches this branch at argument exhaustion.
    fixed(data, 0x16310A3, "498d8424e8010000")
    fixed(data, 0x1631173, "483b41180f84061e0000")
    fixed(data, 0x1632F8D, "f684246002000001")
    fixed(data, 0x1632FC0, "be1c000000")
    fixed(data, 0x1632FCB, "84c00f84c1030000")
    fixed(data, 0x1633394, "488b7c2410be1a000000")
    slots = relative_relocations(data)
    setting_slot = rip_target(data, 0x163339E, b"\xff\x15", 6)
    if setting_slot != 0x64E1B98 or slots[setting_slot] != 0x166ABB0:
        raise ValueError("setting accessor binding changed")
    table = rip_target(data, slots[setting_slot] + 7, b"\x48\x8d\x15", 7)
    setting = table + struct.unpack("<i", read_va(data, table + 26 * 4, 4))[0]
    if table != TABLE or setting != 0x166ACC7:
        raise ValueError("setting jump table changed")
    fixed(data, setting, "c0e8072401c3")
    fixed(data, 0x16333A4, "84c00f84920b0000")
    fixed(data, 0x16333AC, "48c784243001000000000000")
    fixed(data, 0x16333B8, "48c784243801000001000000")
    fixed(data, 0x16333C4, "48c784244001000000000000")
    if rip_target(data, 0x16333F0, b"\xe8", 5) != 0x16462D0:
        raise ValueError("help renderer call changed")
    fixed(data, 0x1633441, "4839c80f854e150000")
    fixed(data, 0x16349B6, "c641300c")
    # Only parser result kinds 0x0f and 0x10 take the explicit-help success arm.
    fixed(data, 0x2AE6092, "04f13c020f8322010000")
    slot = rip_target(data, 0x2AE62F9, b"\xff\x15", 6)
    if slot != 0x64DF6B8 or slots[slot] != 0x1680E80:
        raise ValueError("entry diagnostic binding changed")


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("unexpected #115 SHA-256")
    check(data)
    # Corrupt a copied table row and instruction without altering the artifact.
    for address, expected in [(TABLE + 26 * 4, "jump table"), (0x16349B9, "instruction")]:
        section = next(s for s in sections(data) if s["address"] <= address < s["address"] + s["size"])
        offset = section["offset"] + address - section["address"]
        altered = data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]
        try:
            check(altered)
        except ValueError as err:
            if expected not in str(err):
                raise
        else:
            raise ValueError(f"corruption accepted at {address:#x}")
    print("node #115 omitted subcommand: root setting, renderer edge, failure kind, 2 corruption controls")


if __name__ == "__main__":
    main()
