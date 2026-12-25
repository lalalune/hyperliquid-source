import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import orphan_queue_writer_static as m_orph  # noqa: E402
import packet_env_pair_x5_static as m_pkt  # noqa: E402
import scope_instantiation_static as m_scope  # noqa: E402
import timeout_cache_object_static as m_tco  # noqa: E402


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


class TestMiscElfShstrtabBounds115(unittest.TestCase):
    def test_valid_sections(self):
        shstr = b"\x00.shstrtab\x00.text\x00"
        elf = _build_elf(shstr, shstr.index(b".text"))
        self.assertIn(".text", m_orph.sections(elf))
        self.assertIn(".text", m_pkt.sections(elf))
        self.assertIn(".text", m_scope.Elf(elf).sections)
        self.assertIn(".text", m_tco.sections(elf))

    def test_rejects_unterminated_and_oob_sh_name(self):
        shstr_unterm = b"\x00.shstrtab\x00.text"
        elf_unterm = _build_elf(shstr_unterm, shstr_unterm.index(b".text"))
        shstr_ok = b"\x00.shstrtab\x00"
        elf_oob = _build_elf(shstr_ok, len(shstr_ok))
        for elf in (elf_unterm, elf_oob):
            with self.assertRaises(ValueError):
                m_orph.sections(elf)
            with self.assertRaises(ValueError):
                m_pkt.sections(elf)
            with self.assertRaises(ValueError):
                m_scope.Elf(elf)
            with self.assertRaises(ValueError):
                m_tco.sections(elf)


if __name__ == "__main__":
    unittest.main()
