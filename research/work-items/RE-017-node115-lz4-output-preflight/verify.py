#!/usr/bin/env python3
"""Check node #115's local compression prepare/command/outcome boundaries."""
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

    _, fdes = walk_eh_frame(section(".eh_frame"), sections[".eh_frame"]["va"])
    containing = {rec["entry"]: rec["end"] for rec in fdes}
    extents = {
        0x1505F90: 0x1506406, 0x1502B80: 0x1502D92, 0x1500D20: 0x1500E43,
        0x1560FF0: 0x156129A, 0x1535FD0: 0x153661E,
    }
    assert all(containing[a] == z for a, z in extents.items())
    slots = {a: (info, t) for a, info, t in iter_unpack("<QQq", section(".rela.dyn"))}

    def target(addr, length, width=4):
        return addr + length + int.from_bytes(va(addr + length - width, width), "little", signed=True)

    assert target(0x1561046, 5) == target(0x1561160, 5) == 0x1505F90
    assert va(0x1505FBD, 8) == bytes.fromhex("817c16fc2e6c7a34")
    assert target(0x1505FC5, 6) == 0x150630F
    name = target(0x1505FE8, 7)
    assert slots[name] == (8, 0x459E84) and va(name + 8, 8) == b"\x04" + b"\0"*7
    assert va(0x459E84, 4) == b".lz4"
    assert va(target(0x1505FF9, 7), 3) == b"\xc0\xc0\0"

    assert slots[target(0x150602B, 6)] == (8, 0x1502B80)
    assert va(0x1506031, 5) == bytes.fromhex("807c240801")
    assert target(0x1506036, 2, 1) == 0x1506042
    assert target(0x150603D, 5) == 0x15060E4
    assert slots[target(0x1502BA8, 6)] == (8, 0x1500D20)
    assert va(0x1500DDA, 17) == bytes.fromhex("b800f00000234424483d008000000f94c0")
    assert target(0x1502BB2, 6) == 0x1502CFB
    info, addend = slots[target(0x1502C0E, 6)]
    assert info & 0xffffffff == 6 and addend == 0
    pos = (info >> 32) * 24
    offset = int.from_bytes(section(".dynsym")[pos:pos + 4], "little")
    assert section(".dynstr")[offset:offset + 7] == b"unlink\0"
    assert target(0x1502C17, 2, 1) == 0x1502C25

    assert va(target(0x1506042, 7), 4) == b"--rm"
    assert slots[target(0x150608B, 6)] == slots[target(0x1506152, 6)] == (8, 0x5C67050)
    template = b"\x0alz4 -q -9 \xc0\x01 \xc0\x01 \xc0\0"
    assert va(target(0x150621F, 7), len(template)) == template
    assert slots[target(0x15062BF, 6)] == (8, 0x1535FD0)
    assert target(0x15062E8, 2, 1) == 0x15062F6
    assert va(0x15062F6, 8) == bytes.fromhex("488b842488000000")
    assert va(0x1506302, 8) == bytes.fromhex("0f104424780f1103")

    rows = 0
    for line in (PACKET / "native.txt").read_text().splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)", line)
        if match:
            addr, raw = int(match[1], 16), bytes.fromhex(match[2])
            assert any(a <= addr < addr + len(raw) <= z for a, z in extents.items())
            assert va(addr, len(raw)) == raw, hex(addr)
            rows += 1
    assert rows > 360
    print(f"PASS {TARGET_SHA256}: {len(extents)} containing FDEs, {rows} authenticated instruction rows")
    print("PASS suffix, existing regular-file gate, unlink/error ordering, command and success-only output")


if __name__ == "__main__":
    main()
