import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import elf_index
import re011_balance_read115 as m


def _build_elf_with_non_alloc():
    sec_names = [
        b"", b".text", b".rodata", b".rela.dyn", b".rela.plt",
        b".dynsym", b".dynstr", b".eh_frame_hdr", b".eh_frame",
        b".shstrtab", b".comment", b".debug_info",
    ]
    shstr = bytearray()
    offs = []
    for nm in sec_names:
        offs.append(len(shstr))
        shstr.extend(nm + b"\x00")
    shstr = bytes(shstr)

    eh_va = 0x3020
    cie_body = struct.pack("<I", 0) + bytes([1]) + b"zR\x00" + bytes([1, 0x78, 16, 1, 0x1B, 0])
    cie = struct.pack("<I", len(cie_body)) + cie_body
    fde_off = len(cie)
    fde_body = struct.pack("<IiI", fde_off + 4, 0x1000 - (eh_va + fde_off + 8), 16) + bytes([0, 0, 0, 0])
    fde = struct.pack("<I", len(fde_body)) + fde_body
    eh_bytes = cie + fde + struct.pack("<I", 0)
    hdr_va = 0x3000
    hdr_bytes = struct.pack("<BBBBiIii", 1, 0x1B, 0x03, 0x3B, eh_va - (hdr_va + 4), 1, 0x1000 - hdr_va, (eh_va + fde_off) - hdr_va)

    buf = bytearray(0x100)
    def place(payload):
        while len(buf) % 16:
            buf.append(0)
        o = len(buf)
        buf.extend(payload)
        return o, len(payload)

    o_text, s_text = place(b"\x90" * 16)
    o_ro, s_ro = place(b"\x00" * 16)
    o_rdyn, s_rdyn = place(b"")
    o_rplt, s_rplt = place(b"")
    o_dsym, s_dsym = place(b"\x00" * 24)
    o_dstr, s_dstr = place(b"\x00")
    o_hdr, s_hdr = place(hdr_bytes)
    o_eh, s_eh = place(eh_bytes)
    o_shstr, s_shstr = place(shstr)
    o_comm, s_comm = place(b"NONALLOC_COMMENT")
    o_dbg, s_dbg = place(b"NONALLOC_DEBUG!!")
    while len(buf) % 16:
        buf.append(0)
    shoff = len(buf)

    shdrs = [
        b"\x00" * 64,
        struct.pack("<IIQQQQIIQQ", offs[1], 1, 6, 0x1000, o_text, s_text, 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", offs[2], 1, 2, 0x2000, o_ro, s_ro, 0, 0, 8, 0),
        struct.pack("<IIQQQQIIQQ", offs[3], 4, 2, 0x2100, o_rdyn, s_rdyn, 5, 0, 8, 24),
        struct.pack("<IIQQQQIIQQ", offs[4], 4, 2, 0x2200, o_rplt, s_rplt, 5, 0, 8, 24),
        struct.pack("<IIQQQQIIQQ", offs[5], 11, 2, 0x2300, o_dsym, s_dsym, 6, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", offs[6], 3, 2, 0x2400, o_dstr, s_dstr, 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", offs[7], 1, 2, hdr_va, o_hdr, s_hdr, 0, 0, 4, 0),
        struct.pack("<IIQQQQIIQQ", offs[8], 1, 2, eh_va, o_eh, s_eh, 0, 0, 8, 0),
        struct.pack("<IIQQQQIIQQ", offs[9], 3, 0, 0x0, o_shstr, s_shstr, 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", offs[10], 1, 0, 0x1000, o_comm, s_comm, 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", offs[11], 1, 0, 0x5000, o_dbg, s_dbg, 0, 0, 1, 0),
    ]
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", ehdr, 18, 62)
    struct.pack_into("<I", ehdr, 20, 1)
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<H", ehdr, 52, 64)
    struct.pack_into("<HHH", ehdr, 58, 64, len(shdrs), 9)
    buf[0:64] = ehdr
    return bytes(buf) + b"".join(shdrs)


class TestShfAllocMapOffset(unittest.TestCase):
    def test_ignores_non_alloc_sections(self):
        elf = _build_elf_with_non_alloc()
        secs = elf_index.sections(elf)
        off, name = m.map_offset(secs, 0x1000, 16)
        self.assertEqual((off, name), (0x100, ".text"))
        with self.assertRaises((ValueError, AssertionError, RuntimeError)):
            m.map_offset(secs, 0x5000, 16)


if __name__ == "__main__":
    unittest.main()
