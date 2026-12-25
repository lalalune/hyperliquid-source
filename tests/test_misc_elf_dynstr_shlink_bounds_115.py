import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import signal_fd_producer_static as m_sfd  # noqa: E402
import signal_sv1_writer_static as m_sv1  # noqa: E402
import thread_handle_internals_static as m_thr  # noqa: E402
import timeout_cache_count148_owner_static as m_tc148  # noqa: E402
import timeout_cache_object_fields_static as m_tcfld  # noqa: E402


def _build_elf(terminate=True, oob_sym=False, shstr_unterm=False):
    shstr = b"\x00.shstrtab\x00.dynsym\x00.custom_dynstr\x00.dynstr\x00.rela.dyn" + (b"" if shstr_unterm else b"\x00")
    off_shstr = 64
    gap = b"LEAK\x00"
    real_str = b"\x00linked_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr) + len(gap)
    decoy_str = b"\x00decoy_sym\x00"
    off_decoy = off_real + len(real_str)
    st_name = len(real_str) if oob_sym else 1
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", st_name, 0, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    rela = struct.pack("<QQq", 0x9000, (1 << 32) | 6, 0)
    off_rela = off_dynsym + len(dynsym)
    trailing = b"AFTER\x00"
    shoff = off_rela + len(rela) + len(trailing)

    def shdr(name_off, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = b"".join([
        shdr(0, 0, 0, 0, 0, 0),
        shdr(shstr.index(b".shstrtab"), 3, 0, 0, off_shstr, len(shstr)),
        shdr(shstr.index(b".dynsym"), 11, 2, 0x1000, off_dynsym, len(dynsym), link=3, entsize=24),
        shdr(shstr.index(b".custom_dynstr"), 3, 2, 0x2000, off_real, len(real_str)),
        shdr(shstr.index(b".dynstr"), 3, 2, 0x3000, off_decoy, len(decoy_str)),
        shdr(shstr.index(b".rela.dyn"), 4, 2, 0x4000, off_rela, len(rela), link=2, entsize=24),
    ])
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 6, 1)
    return bytes(ehdr) + shstr + gap + real_str + decoy_str + dynsym + rela + trailing + shdrs


class TestMiscElfDynstrShlinkBounds115(unittest.TestCase):
    def test_follows_dynsym_sh_link(self):
        good = _build_elf(terminate=True)
        secs = m_sfd._sections(good)
        self.assertEqual(m_sfd._sym_name(good, secs, 1), "linked_sym")
        self.assertEqual(m_sv1.Elf(good).syms()[1], "linked_sym")
        self.assertEqual(m_thr.Elf(good).relocation_symbols()[0x9000], "linked_sym")
        self.assertEqual(m_tc148.rela_map(good)[1][0x9000], "linked_sym")
        self.assertEqual(m_tcfld.rela_map(good)[1][0x9000], "linked_sym")

    def test_rejects_unterminated_and_oob_dynstr_and_shstrtab(self):
        for bad in (_build_elf(terminate=False), _build_elf(terminate=True, oob_sym=True)):
            secs = m_sfd._sections(bad)
            with self.assertRaises(ValueError):
                m_sfd._sym_name(bad, secs, 1)
            with self.assertRaises(ValueError):
                m_sv1.Elf(bad).syms()
            with self.assertRaises(ValueError):
                m_thr.Elf(bad).relocation_symbols()
            with self.assertRaises(ValueError):
                m_tc148.rela_map(bad)
            with self.assertRaises(ValueError):
                m_tcfld.rela_map(bad)

        bad_sh = _build_elf(shstr_unterm=True)
        with self.assertRaises(ValueError):
            m_sfd._sections(bad_sh)
        with self.assertRaises(ValueError):
            m_sv1.Elf(bad_sh)
        with self.assertRaises(ValueError):
            m_thr.Elf(bad_sh)


if __name__ == "__main__":
    unittest.main()
