#!/usr/bin/env python3
"""Read node #115 FodName age code as data, never as executable instructions."""
import re
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack
import sys

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from foundation_lsda_call_site import TARGET, TARGET_SHA256, parse_sections, walk_eh_frame


def main():
    if not (__debug__):
        raise AssertionError("run without -O")
    image = (ROOT / TARGET).read_bytes()
    if not (sha256(image).hexdigest() == TARGET_SHA256):
        raise AssertionError()
    sections = {s["name"]: s for s in parse_sections(image)}

    def va(address, n):
        sec, = [s for s in sections.values() if s["type"] != 8
                and s["va"] <= address <= address + n <= s["va"] + s["size"]]
        start = sec["offset"] + address - sec["va"]
        return image[start:start + n]

    def section(name):
        s = sections[name]
        return image[s["offset"]:s["offset"] + s["size"]]

    _, decoded = walk_eh_frame(section(".eh_frame"), sections[".eh_frame"]["va"])
    extents = {
        0x1567C10: 0x1568217, 0x1501F40: 0x15020F0, 0x1505B70: 0x1505CD8,
        0x1565F40: 0x15677FE, 0x5C9C810: 0x5C9CA28, 0x5C84210: 0x5C842D6,
        0x5C842E0: 0x5C843A9,
    }
    ext = {r["entry"]: r["end"] for r in decoded}
    if not (all(ext[a] == z for a, z in extents.items())):
        raise AssertionError()
    slots = {a: (info, t) for a, info, t in iter_unpack("<QQq", section(".rela.dyn"))}

    def target(addr, length, width=4):
        return addr + length + int.from_bytes(va(addr + length - width, width), "little", signed=True)

    def ok(address, expected):
        expected = bytes.fromhex(expected)
        if not (va(address, len(expected)) == expected):
            raise AssertionError(hex(address))

    if not (slots[target(0x1566DE0, 6)] == (8, 0x1567C10)):
        raise AssertionError()
    if not (target(0x1566DEE, 6) == 0x1566F29):
        raise AssertionError()
    if not (target(0x1566E03, 6) == 0x1566FC0):
        raise AssertionError()

    ok(0x1567C21, "833e01")
    if not (target(0x1567C24, 6) == 0x1567EAE):
        raise AssertionError()
    if not (slots[target(0x1567C4B, 6)] == (8, 0x1501F40)):
        raise AssertionError()
    if not (va(target(0x1501F6B, 7), 4) == b"find"):
        raise AssertionError()
    if not (target(0x1501FA6, 5) == 0x15B0450):
        raise AssertionError()
    if not (slots[target(0x1501FF6, 6)] == (8, 0x1536720)):
        raise AssertionError()
    if not (slots[target(0x1567C93, 7)] == (8, 0x1505B70)):
        raise AssertionError()
    if not (target(0x1567E73, 6) == 0x1567F28):
        raise AssertionError()
    if not (slots[target(0x1567EBC, 6)] == slots[target(0x1567EDA, 6)] == (8, 0x1505B70)):
        raise AssertionError()
    if not (target(0x15680A0, 6) == 0x1567F40):
        raise AssertionError()
    if not (target(0x15680AA, 6) == 0x1567F44):
        raise AssertionError()

    if not (slots[target(0x1505B8D, 6)] == (8, 0x5C9C810)):
        raise AssertionError()
    info, addend = slots[target(0x5C9C99E, 6)]
    if not (info & 0xffffffff == 6 and addend == 0):
        raise AssertionError()
    off = int.from_bytes(section(".dynsym")[(info >> 32)*24:(info >> 32)*24 + 4], "little")
    if not (section(".dynstr")[off:off + 7] == b"stat64\0"):
        raise AssertionError()
    ok(0x1505BBB, "31ff")
    if not (target(0x1505BBD, 5) == 0x5C842E0):
        raise AssertionError()
    clock_info, clock_addend = slots[target(0x5C842ED, 6)]
    if not (clock_info & 0xffffffff == 6 and clock_addend == 0):
        raise AssertionError()
    off = int.from_bytes(section(".dynsym")[(clock_info >> 32)*24:(clock_info >> 32)*24 + 4], "little")
    if not (section(".dynstr")[off:off + 14] == b"clock_gettime\0"):
        raise AssertionError()
    if not (target(0x1505BE7, 5) == 0x5C84210):
        raise AssertionError()
    if not (target(0x1505BFA, 6) == 0x1505C8C):
        raise AssertionError()
    if not (va(target(0x1505CBA, 7), 56).startswith(
        b"7fod_age could not convert file mtime to SystemDuration ")):
        raise AssertionError()
    ok(0x1505C1F, "4869c0d34d621048c1e826")
    factor = int.from_bytes(va(0x1505C22, 4), "little")
    shift = va(0x1505C29, 1)[0]
    if not (unpack("<d", va(target(0x1505C32, 8), 8)) == (1_000_000.0,)):
        raise AssertionError()
    for micros in range(1_000_000):
        lower = 1000 * micros
        # Both endpoints of every bucket suffice because multiplication and shift
        # are nondecreasing over normalized nonnegative nanoseconds.
        if not ((lower * factor) >> shift == ((lower + 999) * factor) >> shift == micros):
            raise AssertionError()
    if not ((1000 * (factor - 1)) >> shift != 1):
        raise AssertionError()

    rows = 0
    for line in (PACKET / "native.txt").read_text().splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)", line)
        if match:
            addr, raw = int(match[1], 16), bytes.fromhex(match[2])
            if not (any(a <= addr < addr + len(raw) <= z for a, z in extents.items())):
                raise AssertionError()
            if not (va(addr, len(raw)) == raw):
                raise AssertionError(hex(addr))
            rows += 1
    if not (rows > 400):
        raise AssertionError()
    print(f"PASS {TARGET_SHA256}: {len(extents)} containing FDEs and {rows} instruction rows")
    print("PASS mtime/clock, recursive listing, own fallback, minimum, and strict caller threshold")
    print("PASS 2,000,000 bucket endpoints; lowered reciprocal control rejected")


if __name__ == "__main__":
    main()
