import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dispatcher_table_static as m_disp  # noqa: E402
import error_vtable as m_errv  # noqa: E402
import neighbor_statics as m_neigh  # noqa: E402
import pdi_name_lookup115 as m_pdi  # noqa: E402
from elf_index import sections as elf_sections  # noqa: E402


def _build_elf(r_off, terminate=True, oob_st_name=False):
    # 0: NULL, 1: .shstrtab, 2: .dynsym (link=3), 3: .custom_strtab (STRTAB),
    # 4: .dynstr (decoy STRTAB), 5: .rela.dyn (link=2), 6: .init_array
    shstr = b"\x00.shstrtab\x00.dynsym\x00.custom_strtab\x00.dynstr\x00.rela.dyn\x00.init_array\x00"
    off_shstr = 64
    real_str = b"\x00target_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    decoy_str = b"\x00decoy_sym\x00"
    off_decoy = off_real + len(real_str)
    st_name = len(real_str) if oob_st_name else 1
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", st_name, 0, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    rela = struct.pack("<QQq", r_off, (1 << 32) | 6, 0)
    off_rela = off_dynsym + len(dynsym)
    trailing = b"TRAILING\x00"
    shoff = off_rela + len(rela) + len(trailing)

    def shdr(name_off, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = b"".join([
        shdr(0, 0, 0, 0, 0, 0),
        shdr(shstr.index(b".shstrtab"), 3, 0, 0, off_shstr, len(shstr)),
        shdr(shstr.index(b".dynsym"), 11, 2, 0x1000, off_dynsym, len(dynsym), link=3, entsize=24),
        shdr(shstr.index(b".custom_strtab"), 3, 2, 0x2000, off_real, len(real_str)),
        shdr(shstr.index(b".dynstr"), 3, 2, 0x3000, off_decoy, len(decoy_str)),
        shdr(shstr.index(b".rela.dyn"), 4, 2, 0x4000, off_rela, len(rela), link=2, entsize=24),
        shdr(shstr.index(b".init_array"), 14, 3, 0x5000, off_rela, 8),
    ])
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 7, 1)
    return bytes(ehdr) + shstr + real_str + decoy_str + dynsym + rela + trailing + shdrs


class TestRelocationsStrtabBounds115(unittest.TestCase):
    def test_valid_sh_link_resolution(self):
        slot = next(iter(m_disp.SLOTS))
        elf = _build_elf(slot, terminate=True)
        self.assertEqual(m_disp.relocations(elf)["slots"][slot]["symbol"], "target_sym")
        self.assertEqual(m_errv.relocations(elf)["map"][slot]["symbol"], "target_sym")
        self.assertEqual(m_neigh.relocations(elf)["map"][slot]["symbol"], "target_sym")
        self.assertEqual(m_pdi.relocations(elf, elf_sections(elf))[slot], ("glob_dat", "target_sym"))

    def test_rejects_unterminated_and_oob_symbol_name(self):
        slot = next(iter(m_disp.SLOTS))
        for elf in (_build_elf(slot, terminate=False), _build_elf(slot, terminate=True, oob_st_name=True)):
            with self.assertRaises(ValueError):
                m_disp.relocations(elf)
            with self.assertRaises(ValueError):
                m_errv.relocations(elf)
            with self.assertRaises(ValueError):
                m_neigh.relocations(elf)
            with self.assertRaises(ValueError):
                m_pdi.relocations(elf, elf_sections(elf))


if __name__ == "__main__":
    unittest.main()
