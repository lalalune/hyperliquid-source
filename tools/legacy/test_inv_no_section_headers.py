#!/usr/bin/env python3
"""tools/legacy/inv.py must inventory ELFs without section names.

ELF gABI: e_shoff == 0 means there is no section header table
(e.g. `strip --strip-section-headers`, which leaves a runnable
binary), and e_shstrndx == SHN_UNDEF (0) means there is no
section-name string table. The inventory script indexed
secs[shstrndx] unconditionally, so the first case crashed with
IndexError and the second decoded section "names" out of the ELF
header bytes, instead of reporting the basics and the embedded
stamps/crates that do not need sections at all.
"""
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

INV = Path(__file__).resolve().parent / "inv.py"
RUSTC = b"/rustc/" + b"a" * 40 + b"/library/std/src/lib.rs\0"


def sh(name, typ, flags, addr, off, size, link=0):
    return struct.pack(
        "<IIQQQQIIQQ", name, typ, flags, addr, off, size, link, 0, 1, 0
    )


def build_elf(shoff, shnum, shstrndx, sections=b"", tail=b""):
    ehdr = bytearray(64)
    ehdr[:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into(
        "<HHIQQQIHHHHHH", ehdr, 16,
        3, 0x3E, 1, 0x401000, 0, shoff, 0, 64, 0, 0, 64, shnum, shstrndx,
    )
    return bytes(ehdr) + sections + tail + RUSTC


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


def test_no_section_headers():
    # strip --strip-section-headers shape: no table at all.
    report = inventory(build_elf(0, 0, 0))
    assert report["machine"] == "x86-64", report
    assert report["entry"] == "0x401000", report
    assert report["sections"] == {}, report
    assert report["has_symtab"] is False, report
    assert report["rustc_commits"] == ["a" * 40], report


def test_no_section_name_table():
    shstr = b"\0.text\0.shstrtab\0"
    sections = (
        sh(0, 0, 0, 0, 0, 0)
        + sh(1, 1, 6, 0x401000, 256, 4)
        + sh(7, 3, 0, 0, 256, len(shstr))
    )
    # Sections exist but e_shstrndx is SHN_UNDEF: names unknown.
    report = inventory(build_elf(64, 3, 0, sections, shstr))
    assert report["sections"] == {}, report
    assert report["rustc_commits"] == ["a" * 40], report
    # Control: same binary with a real shstrtab keeps its names.
    report = inventory(build_elf(64, 3, 2, sections, shstr))
    assert report["sections"] == {".text": 4, ".shstrtab": len(shstr)}, report


def test_out_of_range_section_name_table():
    shstr = b"\0.text\0.shstrtab\0"
    sections = (
        sh(0, 0, 0, 0, 0, 0)
        + sh(1, 1, 6, 0x401000, 256, 4)
        + sh(7, 3, 0, 0, 256, len(shstr))
    )
    # e_shstrndx past the table (short of SHN_XINDEX): names unknown,
    # not an IndexError.
    report = inventory(build_elf(64, 3, 99, sections, shstr))
    assert report["sections"] == {}, report
    assert report["rustc_commits"] == ["a" * 40], report


if __name__ == "__main__":
    test_no_section_headers()
    test_no_section_name_table()
    test_out_of_range_section_name_table()
    print("ALL TESTS PASSED (3)")
