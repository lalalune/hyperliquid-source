import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bit9_arms_static as m0  # noqa: E402
import bit9_f1_trace_static as m1  # noqa: E402
import bit9_f2_trace_static as m2  # noqa: E402
import bit9_f3_trace_static as m3  # noqa: E402
import bit9_f4_trace_static as m4  # noqa: E402


def _build_elf(shstr, text_name_off):
    off_shstr = 64
    trailing = b"LEAKED\x00"
    shoff = off_shstr + len(shstr) + len(trailing)

    def shdr(name_off, typ, off, size):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, 0, 0, off, size, 0, 0, 1, 0)

    shdrs = b"".join([
        shdr(0, 0, 0, 0),
        shdr(1, 3, off_shstr, len(shstr)),
        shdr(text_name_off, 1, off_shstr, 0),
    ])
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 3, 1)
    return bytes(ehdr) + shstr + trailing + shdrs


class TestBit9SectionsShstrtabBounds115(unittest.TestCase):
    def test_valid_sections(self):
        shstr = b"\x00.shstrtab\x00.text\x00"
        elf = _build_elf(shstr, shstr.index(b".text"))
        for mod in (m0, m1, m2, m3, m4):
            names = [s["name"] for s in mod.sections(elf)]
            self.assertEqual(names, ["", ".shstrtab", ".text"], mod.__name__)

    def test_rejects_unterminated_and_oob_sh_name(self):
        # Unterminated .text in .shstrtab with trailing NUL right outside the section
        shstr_unterm = b"\x00.shstrtab\x00.text"
        elf_unterm = _build_elf(shstr_unterm, shstr_unterm.index(b".text"))
        # sh_name >= shstrtab size pointing into trailing bytes
        shstr_ok = b"\x00.shstrtab\x00"
        elf_oob = _build_elf(shstr_ok, len(shstr_ok))
        for mod in (m0, m1, m2, m3, m4):
            with self.assertRaises(ValueError, msg=f"{mod.__name__} unterminated"):
                mod.sections(elf_unterm)
            with self.assertRaises(ValueError, msg=f"{mod.__name__} oob sh_name"):
                mod.sections(elf_oob)


if __name__ == "__main__":
    unittest.main()
