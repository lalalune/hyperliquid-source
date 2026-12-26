#!/usr/bin/env python3
"""Engine GOT table: IRELATIVE is an address, TLS types are not imports."""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "reloc_engine", ROOT / "research/work-items/RE-001-node115-relocation-engine/engine.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def synthetic_elf():
    names = ["", ".text", ".eh_frame_hdr", ".eh_frame", ".rela.dyn", ".dynsym",
             ".dynstr", ".got", ".got.plt", ".plt", ".rela.plt", ".shstrtab"]
    shstr = b""
    name_off = {}
    for n in names:
        name_off[n] = len(shstr)
        shstr += n.encode() + b"\0"
    dynstr = b"\0memcmp\0"
    dynsym = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    got = 0x6000
    rela = b"".join(struct.pack("<QQq", *e) for e in [
        (got, 8, 0x10000),                 # RELATIVE -> .text
        (got + 8, (1 << 32) | 6, 0),       # GLOB_DAT memcmp
        (got + 16, 16, 0),                 # DTPMOD64 (TLS GD/LD)
        (got + 24, 17, -16),               # DTPOFF64
        (got + 32, 18, -32),               # TPOFF64 (TLS IE)
        (got + 40, 37, 0x10010),           # IRELATIVE resolver in .text
    ])
    # .eh_frame_hdr: version/encodings, eh_frame_ptr delta to 0x21000, count 0.
    hdr = bytes([1, 0x1B, 0x03, 0x3B]) + struct.pack("<iI", 0x21000 - (0x20000 + 4), 0)
    plt = bytes(16) + b"\xff\x25" + struct.pack("<i", 0x6100 - (0x7000 + 16 + 6)) + bytes(10)
    rela_plt = struct.pack("<QQq", 0x6100, (1 << 32) | 7, 0)
    bodies = {
        ".text": (0x10000, b"\xc3" * 0x100, 6, 1),
        ".eh_frame_hdr": (0x20000, hdr, 2, 1),
        ".eh_frame": (0x21000, bytes(16), 2, 1),
        ".rela.dyn": (0x3000, rela, 2, 4),
        ".dynsym": (0x3100, dynsym, 2, 11),
        ".dynstr": (0x3200, dynstr, 2, 3),
        ".got": (got, bytes(0x100), 3, 1),
        ".got.plt": (0x6100, bytes(0x100), 3, 1),
        ".plt": (0x7000, plt, 6, 1),
        ".rela.plt": (0x3300, rela_plt, 2, 4),
        ".shstrtab": (0, shstr, 0, 3),
    }
    blob = bytearray(0x1000)
    # One PT_TLS program header at offset 64: vaddr 0x8000, memsz 0x40, align 0x10.
    struct.pack_into("<IIQQQQQQ", blob, 64, 7, 4, 0, 0x8000, 0x8000, 0x40, 0x40, 0x10)
    rows = [(0, 0, 0, 0, 0, 0)]
    for n in names[1:]:
        addr, data, flags, typ = bodies[n]
        off = len(blob)
        blob += data
        rows.append((name_off[n], typ, flags, addr, off, len(data)))
    shoff = len(blob)
    for name, typ, flags, addr, off, size in rows:
        blob += struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, 0, 0, 8, 0)
    blob[0:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", blob, 32, 64)   # e_phoff
    struct.pack_into("<H", blob, 56, 1)    # e_phnum
    struct.pack_into("<Q", blob, 40, shoff)
    struct.pack_into("<HHH", blob, 58, 64, len(rows), len(rows) - 1)
    return bytes(blob), got


class GotTypes(unittest.TestCase):
    def test_got_values_by_relocation_type(self):
        blob, got = synthetic_elf()
        image = MOD.Image(blob)
        self.assertEqual(image.got[got], 0x10000)
        self.assertEqual(image.got[got + 8], "import:memcmp")
        self.assertEqual(image.got[got + 16], "tls:16:0")
        self.assertEqual(image.got[got + 24], "tls:17:-16")
        self.assertEqual(image.got[got + 32], "tls:18:-32")
        self.assertEqual(image.got[got + 40], 0x10010)
        self.assertEqual(image.plt_of["memcmp"], 0x7010)


if __name__ == "__main__":
    unittest.main()
