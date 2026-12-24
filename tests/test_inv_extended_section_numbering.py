#!/usr/bin/env python3
"""tools/legacy/inv.py must read ELF extended section numbering.

ELF gABI: when e_shnum is 0 and a section header table exists, the
real section count is section 0's sh_size; when e_shstrndx is
SHN_XINDEX (0xffff), the real section-name string table index is
section 0's sh_link. The inventory script used both header fields
raw, so a valid ELF using either escape crashed with IndexError.
"""
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INV = ROOT / "tools" / "legacy" / "inv.py"


def build_elf(shnum, shstrndx, ext_size, ext_link):
    shstr = b"\0.text\0.shstrtab\0"
    text_off = 256 + len(shstr)
    ehdr = bytearray(64)
    ehdr[:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into(
        "<HHIQQQIHHHHHH", ehdr, 16,
        2, 0x3E, 1, 0x401000, 0, 64, 0, 64, 0, 0, 64, shnum, shstrndx,
    )

    def sh(name, typ, flags, addr, off, size, link, info, align, entsize):
        return struct.pack(
            "<IIQQQQIIQQ", name, typ, flags, addr, off, size,
            link, info, align, entsize,
        )

    return (
        bytes(ehdr)
        + sh(0, 0, 0, 0, 0, ext_size, ext_link, 0, 0, 0)
        + sh(1, 1, 6, 0x401000, text_off, 4, 0, 0, 16, 0)
        + sh(7, 3, 0, 0, 256, len(shstr), 0, 0, 1, 0)
        + shstr
        + b"\x90\x90\x90\xc3"
    )


def inventory(data):
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "input.elf"
        out = Path(tmp) / "out.json"
        binary.write_bytes(data)
        subprocess.run(
            [sys.executable, "-I", str(INV), str(binary), str(out)],
            check=True, capture_output=True, text=True,
        )
        return json.loads(out.read_text())


def test_extended_section_numbering():
    expected_sections = {".text": 4, ".shstrtab": 17}
    variants = {
        "normal": (3, 2, 0, 0),
        "extended count": (0, 2, 3, 0),
        "extended shstrndx": (3, 0xFFFF, 0, 2),
        "both extended": (0, 0xFFFF, 3, 2),
    }
    for label, args in variants.items():
        report = inventory(build_elf(*args))
        assert report["machine"] == "x86-64", label
        assert report["entry"] == "0x401000", label
        assert report["sections"] == expected_sections, (label, report)


if __name__ == "__main__":
    test_extended_section_numbering()
    print("ALL TESTS PASSED (1)")
