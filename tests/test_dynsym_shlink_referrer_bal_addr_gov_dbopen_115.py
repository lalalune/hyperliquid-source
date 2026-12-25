import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import elf_index  # noqa: E402
import re010_gov_vote_115 as m_gov  # noqa: E402
import re010_set_referrer_115 as m_ref  # noqa: E402
import re011_balance_read115 as m_bal  # noqa: E402
import re015_db_root_open_115 as m_db  # noqa: E402
import re21_address_set115 as m_addr  # noqa: E402


def _build_elf(terminate=True, sh_link=3):
    shstr = b"\x00.shstrtab\x00.dynsym\x00.custom_dynstr\x00.dynstr\x00"
    off_shstr = 64
    real_str = b"\x00target_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    decoy_str = b"\x00decoy_wrong\x00"
    off_decoy = off_real + len(real_str)
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    shoff = off_dynsym + len(dynsym)

    def shdr(name_off, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = b"".join([
        shdr(0, 0, 0, 0, 0, 0),
        shdr(shstr.index(b".shstrtab"), 3, 0, 0, off_shstr, len(shstr)),
        shdr(shstr.index(b".dynsym"), 11, 2, 0x1000, off_dynsym, len(dynsym), link=sh_link, entsize=24),
        shdr(shstr.index(b".custom_dynstr"), 3, 2, 0x2000, off_real, len(real_str)),
        shdr(shstr.index(b".dynstr"), 3, 2, 0x3000, off_decoy, len(decoy_str)),
    ])
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 5, 1)
    return bytes(ehdr) + shstr + real_str + decoy_str + dynsym + shdrs


def _make_img(cls, data, secs, attr):
    img = cls.__new__(cls)
    img.data = data
    setattr(img, attr, secs)
    return img


class TestDynsymShlinkImageSymbolBatch(unittest.TestCase):
    def test_follows_sh_link_all_five(self):
        data = _build_elf(terminate=True, sh_link=3)
        secs = elf_index.sections(data)
        self.assertEqual(m_ref.dyn_name(_make_img(m_ref.Image, data, secs, "secs"), 1), "target_sym")
        self.assertEqual(m_bal.dynamic_symbol(_make_img(m_bal.Image, data, secs, "secs"), 1)[0], "target_sym")
        self.assertEqual(m_addr.symbol_name(_make_img(m_addr.Image, data, secs, "sections"), 1), "target_sym")
        self.assertEqual(_make_img(m_gov.Image, data, secs, "sections").symbol(1), "target_sym")
        self.assertEqual(_make_img(m_db.Image, data, secs, "sections").symbol_name(1), "target_sym")

    def test_rejects_bad_sh_link_and_unterminated(self):
        for bad in (_build_elf(terminate=True, sh_link=2), _build_elf(terminate=False, sh_link=3)):
            secs = elf_index.sections(bad)
            with self.assertRaises(ValueError):
                m_ref.dyn_name(_make_img(m_ref.Image, bad, secs, "secs"), 1)
            with self.assertRaises(ValueError):
                m_bal.dynamic_symbol(_make_img(m_bal.Image, bad, secs, "secs"), 1)
            with self.assertRaises(ValueError):
                m_addr.symbol_name(_make_img(m_addr.Image, bad, secs, "sections"), 1)
            with self.assertRaises(ValueError):
                _make_img(m_gov.Image, bad, secs, "sections").symbol(1)
            with self.assertRaises(ValueError):
                _make_img(m_db.Image, bad, secs, "sections").symbol_name(1)


if __name__ == "__main__":
    unittest.main()
