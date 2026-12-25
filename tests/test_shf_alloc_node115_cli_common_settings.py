import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_cli_common_settings as m


def _build_rich_elf_with_non_alloc():
    sec_names = [
        b"", b".text", b".rodata", b".rela.dyn", b".rela.plt",
        b".dynsym", b".dynstr", b".eh_frame_hdr", b".eh_frame",
        b".gcc_except_table", b".symtab", b".strtab", b".shstrtab",
        b".comment", b".debug_info",
    ]
    shstr = bytearray()
    name_offs = []
    for nm in sec_names:
        name_offs.append(len(shstr))
        shstr.extend(nm + b"\x00")
    shstr = bytes(shstr)

    text_bytes = b"\x90" * 16
    rodata_bytes = b"\x00" * 16
    rela_dyn_bytes = b""
    rela_plt_bytes = b""
    dynsym_bytes = b"\x00" * 24
    dynstr_bytes = b"\x00"
    # Valid minimal .eh_frame_hdr pointing to .eh_frame at 0x3020 + 1 valid FDE at 0x1000..0x1010
    eh_va = 0x3020
    cie_body = struct.pack("<I", 0) + bytes([1]) + b"zR\x00" + bytes([1, 0x78, 16, 1, 0x1B, 0])
    cie = struct.pack("<I", len(cie_body)) + cie_body
    fde_off = len(cie)
    fde_body = struct.pack("<IiI", fde_off + 4, 0x1000 - (eh_va + fde_off + 8), 16) + bytes([0, 0, 0, 0])
    fde = struct.pack("<I", len(fde_body)) + fde_body
    eh_bytes = cie + fde + struct.pack("<I", 0)
    hdr_va = 0x3000
    hdr_bytes = struct.pack("<BBBBiIii", 1, 0x1B, 0x03, 0x3B, eh_va - (hdr_va + 4), 1, 0x1000 - hdr_va, (eh_va + fde_off) - hdr_va)
    lsda_bytes = b"\x00" * 16
    symtab_bytes = b"\x00" * 24
    strtab_bytes = b"\x00"
    comment_bytes = b"NONALLOC_COMMENT"
    debug_bytes = b"NONALLOC_DEBUG!!"

    buf = bytearray(0x100)
    def place(payload):
        while len(buf) % 16:
            buf.append(0)
        off = len(buf)
        buf.extend(payload)
        return off, len(payload)

    o_text, s_text = place(text_bytes)
    o_ro, s_ro = place(rodata_bytes)
    o_rdyn, s_rdyn = place(rela_dyn_bytes)
    o_rplt, s_rplt = place(rela_plt_bytes)
    o_dsym, s_dsym = place(dynsym_bytes)
    o_dstr, s_dstr = place(dynstr_bytes)
    o_hdr, s_hdr = place(hdr_bytes)
    o_eh, s_eh = place(eh_bytes)
    o_lsda, s_lsda = place(lsda_bytes)
    o_sym, s_sym = place(symtab_bytes)
    o_str, s_str = place(strtab_bytes)
    o_shstr, s_shstr = place(shstr)
    o_comm, s_comm = place(comment_bytes)
    o_dbg, s_dbg = place(debug_bytes)
    while len(buf) % 16:
        buf.append(0)
    shoff = len(buf)

    shdrs = [
        b"\x00" * 64,
        struct.pack("<IIQQQQIIQQ", name_offs[1], 1, 6, 0x1000, o_text, s_text, 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", name_offs[2], 1, 2, 0x2000, o_ro, s_ro, 0, 0, 8, 0),
        struct.pack("<IIQQQQIIQQ", name_offs[3], 4, 2, 0x2100, o_rdyn, s_rdyn, 5, 0, 8, 24),
        struct.pack("<IIQQQQIIQQ", name_offs[4], 4, 2, 0x2200, o_rplt, s_rplt, 5, 0, 8, 24),
        struct.pack("<IIQQQQIIQQ", name_offs[5], 11, 2, 0x2300, o_dsym, s_dsym, 6, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", name_offs[6], 3, 2, 0x2400, o_dstr, s_dstr, 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", name_offs[7], 1, 2, hdr_va, o_hdr, s_hdr, 0, 0, 4, 0),
        struct.pack("<IIQQQQIIQQ", name_offs[8], 1, 2, eh_va, o_eh, s_eh, 0, 0, 8, 0),
        struct.pack("<IIQQQQIIQQ", name_offs[9], 1, 2, 0x3200, o_lsda, s_lsda, 0, 0, 4, 0),
        struct.pack("<IIQQQQIIQQ", name_offs[10], 2, 0, 0x0, o_sym, s_sym, 11, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", name_offs[11], 3, 0, 0x0, o_str, s_str, 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", name_offs[12], 3, 0, 0x0, o_shstr, s_shstr, 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", name_offs[13], 1, 0, 0x1000, o_comm, s_comm, 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", name_offs[14], 1, 0, 0x5000, o_dbg, s_dbg, 0, 0, 1, 0),
    ]
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", ehdr, 18, 62)
    struct.pack_into("<I", ehdr, 20, 1)
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<H", ehdr, 52, 64)
    struct.pack_into("<HHH", ehdr, 58, 64, len(shdrs), 12)
    buf[0:64] = ehdr
    return bytes(buf) + b"".join(shdrs)


class TestImageShfAllocFilter(unittest.TestCase):
    def test_image_ignores_non_alloc_sections_for_va_lookups(self):
        elf = _build_rich_elf_with_non_alloc()
        img = m.Image(elf)
        res = img.read(0x1000, 16)
        raw = next((x for x in res if isinstance(x, (bytes, bytearray))), res) if isinstance(res, tuple) else res
        self.assertEqual(bytes(raw), b"\x90" * 16)
        with self.assertRaises((ValueError, AssertionError, KeyError, RuntimeError)):
            img.read(0x5000, 16)


if __name__ == "__main__":
    unittest.main()
