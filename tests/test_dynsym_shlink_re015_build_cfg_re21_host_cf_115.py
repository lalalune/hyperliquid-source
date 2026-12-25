import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import elf_index  # noqa: E402
import re015_build_selection_115 as m_bld  # noqa: E402
import re015_static_config_115 as m_cfg  # noqa: E402
import re21_call_host115 as m_host  # noqa: E402
import re21_callframe_input115 as m_cf  # noqa: E402


def _build_elf(terminate=True, sh_link=3):
    shstr = b"\x00.shstrtab\x00.dynsym\x00.custom_dynstr\x00.dynstr\x00.rela.dyn\x00.got\x00"
    off_shstr = 64
    real_str = b"\x00linked_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    decoy_str = b"\x00decoy_sym\x00"
    off_decoy = off_real + len(real_str)
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    rela = struct.pack("<QQq", 0x9000, (1 << 32) | 6, 0)
    off_rela = off_dynsym + len(dynsym)
    got = b"\x00" * 16
    off_got = off_rela + len(rela)
    shoff = off_got + len(got)

    def shdr(name_off, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = b"".join([
        shdr(0, 0, 0, 0, 0, 0),
        shdr(shstr.index(b".shstrtab"), 3, 0, 0, off_shstr, len(shstr)),
        shdr(shstr.index(b".dynsym"), 11, 2, 0x1000, off_dynsym, len(dynsym), link=sh_link, entsize=24),
        shdr(shstr.index(b".custom_dynstr"), 3, 2, 0x2000, off_real, len(real_str)),
        shdr(shstr.index(b".dynstr"), 3, 2, 0x3000, off_decoy, len(decoy_str)),
        shdr(shstr.index(b".rela.dyn"), 4, 2, 0x4000, off_rela, len(rela), link=2, entsize=24),
        shdr(shstr.index(b".got"), 1, 3, 0x9000, off_got, len(got)),
    ])
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 7, 1)
    return bytes(ehdr) + shstr + real_str + decoy_str + dynsym + rela + got + shdrs


class TestDynsymShlinkRe015Re21Relocs(unittest.TestCase):
    def test_follows_sh_link_all_four(self):
        data = _build_elf(terminate=True, sh_link=3)
        secs = elf_index.sections(data)
        self.assertEqual(m_bld.relocations(data, secs, [0x9000])[0x9000]["symbol"], "linked_sym")
        self.assertEqual(m_cfg.imported_relocations(data, secs, [0x9000])[0x9000][0], "linked_sym")
        self.assertEqual(m_host.symbol_relocation(data, secs, 0x9000)["name"], "linked_sym")
        rows = m_cf.relocation_rows(data, secs, [("slot0", 0x9000, 6, "linked_sym")])
        self.assertEqual(rows[0][5], "linked_sym")

    def test_rejects_bad_sh_link(self):
        bad = _build_elf(terminate=True, sh_link=2)
        secs = elf_index.sections(bad)
        with self.assertRaises(ValueError):
            m_bld.relocations(bad, secs, [0x9000])
        with self.assertRaises(ValueError):
            m_cfg.imported_relocations(bad, secs, [0x9000])
        with self.assertRaises(ValueError):
            m_host.symbol_relocation(bad, secs, 0x9000)
        with self.assertRaises(ValueError):
            m_cf.relocation_rows(bad, secs, [("slot0", 0x9000, 6, "linked_sym")])


if __name__ == "__main__":
    unittest.main()
