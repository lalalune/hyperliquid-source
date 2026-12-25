import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import map_remove_static as m_rem  # noqa: E402
import grow_family_panic_static as m_growp  # noqa: E402
import map_grow_panic_static as m_mgrowp  # noqa: E402


def _build_elf(terminate=True, oob_name=False):
    shstr = b"\x00.shstrtab\x00.dynsym\x00.custom_dynstr\x00.dynstr\x00"
    off_shstr = 64
    real_str = b"\x00linked_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    decoy_str = b"\x00decoy_sym\x00"
    off_decoy = off_real + len(real_str)
    st_name = len(real_str) if oob_name else 1
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", st_name, 0, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    trailing = b"LEAK\x00"
    shoff = off_dynsym + len(dynsym) + len(trailing)

    def shdr(name_off, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = b"".join([
        shdr(0, 0, 0, 0, 0, 0),
        shdr(shstr.index(b".shstrtab"), 3, 0, 0, off_shstr, len(shstr)),
        shdr(shstr.index(b".dynsym"), 11, 2, 0x1000, off_dynsym, len(dynsym), link=3, entsize=24),
        shdr(shstr.index(b".custom_dynstr"), 3, 2, 0x2000, off_real, len(real_str)),
        shdr(shstr.index(b".dynstr"), 3, 2, 0x3000, off_decoy, len(decoy_str)),
    ])
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 5, 1)
    return bytes(ehdr) + shstr + real_str + decoy_str + dynsym + trailing + shdrs


class TestDynsymNamesMapB115(unittest.TestCase):
    def test_follows_sh_link_and_bounds_strtab(self):
        good = _build_elf(terminate=True)
        unterm = _build_elf(terminate=False)
        oob = _build_elf(terminate=True, oob_name=True)

        self.assertEqual(m_rem._dynsym_names(good)[1], "linked_sym")
        with self.assertRaises(ValueError):
            m_rem._dynsym_names(unterm)
        with self.assertRaises(ValueError):
            m_rem._dynsym_names(oob)

        for mod in (m_growp, m_mgrowp):
            secs_good = mod._sections(good)
            self.assertEqual(mod._dynsym_names(secs_good, good)[1], "linked_sym", mod.__name__)
            with self.assertRaises(ValueError, msg=f"{mod.__name__} unterminated"):
                mod._dynsym_names(mod._sections(unterm), unterm)
            with self.assertRaises(ValueError, msg=f"{mod.__name__} oob"):
                mod._dynsym_names(mod._sections(oob), oob)


if __name__ == "__main__":
    unittest.main()
