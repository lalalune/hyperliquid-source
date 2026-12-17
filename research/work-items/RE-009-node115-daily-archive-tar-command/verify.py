#!/usr/bin/env python3
"""Bind daily EVM archive command preparation to the unexecuted node #115 ELF."""

from hashlib import sha256
from pathlib import Path
import re
from struct import iter_unpack
import sys

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from foundation_lsda_call_site import TARGET, TARGET_SHA256, parse_sections, walk_eh_frame


def main():
    assert __debug__, "run without -O"
    image = (ROOT / TARGET).read_bytes()
    assert sha256(image).hexdigest() == TARGET_SHA256
    sections = {s["name"]: s for s in parse_sections(image)}

    def va(address, n):
        sec, = [s for s in sections.values() if s["type"] != 8
                and s["va"] <= address <= address + n <= s["va"] + s["size"]]
        off = sec["offset"] + address - sec["va"]
        return image[off:off + n]

    def section(name):
        s = sections[name]
        return image[s["offset"]:s["offset"] + s["size"]]

    _, indexed = walk_eh_frame(section(".eh_frame"), sections[".eh_frame"]["va"])
    extents = {
        0x38C40F0: 0x38C51EE, 0x3D71A60: 0x3D71DF8, 0x37C0160: 0x37C033E,
        0x1500D20: 0x1500E43, 0x15B0450: 0x15B0625, 0x1535FD0: 0x153661E,
    }
    bounds = {r["entry"]: r["end"] for r in indexed}
    assert all(bounds[a] == z for a, z in extents.items())
    slots = {a: (info, target) for a, info, target in iter_unpack("<QQq", section(".rela.dyn"))}

    def target(address, size, width=4):
        return address + size + int.from_bytes(va(address + size - width, width), "little", signed=True)

    assert target(0x38C4379, 6) == 0x38C4622  # zero selected rows
    assert target(0x38C4478, 7) == 0x438F1B
    assert va(0x438F1B, 43).startswith(b"\xc0\x1c/data/daily_evm_checkpoints/\xc0\x01/\xc0\x01_\xc0\x04.tar\0")
    assert slots[target(0x38C44B5, 6)] == (8, 0x1500D20)
    assert va(0x1500DDA, 17) == bytes.fromhex("b800f00000234424483d008000000f94c0")
    assert target(0x38C44BD, 6) == 0x38C4755  # only false final-file result prepares tar
    assert va(target(0x38C4772, 7), 15) == b"\xc0\x0b/checkpoint\x00,"
    assert target(0x38C4819, 5) == 0x37C0160
    marker = target(0x38C4838, 7)
    assert slots[marker] == (8, 0x7A1497) and va(marker + 8, 8) == b"\x0c" + b"\0"*7
    assert va(0x7A1497, 12) == b"TAR_COMPLETE"
    assert va(target(0x38C4850, 7), 19) == b'\x0e--exclude="**/\xc0\x01"\x00'
    for address, word in [(0x38C48C7, b"tar"), (0x38C48FA, b"-C"), (0x38C492D, b"-cf")]:
        assert va(target(address, 7), len(word)) == word
    assert target(0x38C4985, 5) == 0x3D71A60
    assert target(0x38C49BE, 5) == 0x15B0450
    assert va(target(0x15B052F, 7), 1) == b" "
    assert target(0x15B0546, 5) == 0x150D100
    assert slots[target(0x38C4A1A, 6)] == (8, 0x1535FD0)
    assert va(target(0x15361F1, 7), 2) == b"-c"
    assert va(target(0x153621C, 7), 7) == b"/bin/sh"

    n = 0
    for line in (PACKET / "native.txt").read_text().splitlines():
        row = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)", line)
        if row:
            address, raw = int(row[1], 16), bytes.fromhex(row[2])
            assert any(a <= address < address + len(raw) <= z for a, z in extents.items())
            assert va(address, len(raw)) == raw, hex(address)
            n += 1
    assert n > 250
    print(f"PASS {TARGET_SHA256}: {len(extents)} FDEs; {n} authenticated instruction rows")
    print('PASS final regular-file gate, exclusion format, prefix and shell handoffs')


if __name__ == "__main__":
    main()
