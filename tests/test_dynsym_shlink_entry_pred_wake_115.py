import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import entry_start_static as m_entry  # noqa: E402
import predicate_chain_static as m_pred  # noqa: E402
import wake_vtable_callmut_static as m_wake  # noqa: E402


def _build_elf(terminate=True):
    # Sections:
    # 0: SHT_NULL
    # 1: .shstrtab
    # 2: .dynsym (sh_link=3 -> .custom_strtab)
    # 3: .custom_strtab (SHT_STRTAB)
    # 4: .dynstr (decoy SHT_STRTAB)
    # 5: .eh_frame_hdr (empty count=0 so wake_vtable_callmut_static.Elf initializes cleanly)
    shstr = b"\x00.shstrtab\x00.dynsym\x00.custom_strtab\x00.dynstr\x00.eh_frame_hdr\x00"
    off_shstr = 64
    real_str = b"\x00linked_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    decoy_str = b"\x00decoy_sym\x00"
    off_decoy = off_real + len(real_str)
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    eh_hdr = struct.pack("<BBBBII", 1, 0x1B, 0x03, 0x3B, 0, 0)
    off_eh_hdr = off_dynsym + len(dynsym)
    sentinel = b"TRAILING\x00"
    shoff = off_eh_hdr + len(eh_hdr) + len(sentinel)

    def shdr(name_off, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, 0, 1, entsize)

    n_shstr = shstr.index(b".shstrtab")
    n_dynsym = shstr.index(b".dynsym")
    n_custom = shstr.index(b".custom_strtab")
    n_dynstr = shstr.index(b".dynstr")
    n_ehhdr = shstr.index(b".eh_frame_hdr")

    shdrs = b"".join([
        shdr(0, 0, 0, 0, 0, 0),
        shdr(n_shstr, 3, 0, 0, off_shstr, len(shstr)),
        shdr(n_dynsym, 11, 2, 0x1000, off_dynsym, len(dynsym), link=3, entsize=24),
        shdr(n_custom, 3, 2, 0x2000, off_real, len(real_str)),
        shdr(n_dynstr, 3, 2, 0x3000, off_decoy, len(decoy_str)),
        shdr(n_ehhdr, 1, 2, 0x4000, off_eh_hdr, len(eh_hdr)),
    ])
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 6, 1)
    return bytes(ehdr) + shstr + real_str + decoy_str + dynsym + eh_hdr + sentinel + shdrs


class TestDynsymShlinkAndBounds115(unittest.TestCase):
    def test_follows_dynsym_sh_link_instead_of_hardcoded_dynstr(self):
        elf = _build_elf(terminate=True)
        self.assertEqual(m_entry.dynsym_name(elf, 1), "linked_sym")
        self.assertEqual(m_pred.dynsym_name(elf, 1), "linked_sym")
        self.assertEqual(m_wake.Elf(elf).dynsym_name(1), "linked_sym")

    def test_rejects_unterminated_name_past_strtab_end(self):
        elf = _build_elf(terminate=False)
        with self.assertRaises(ValueError):
            m_entry.dynsym_name(elf, 1)
        with self.assertRaises(ValueError):
            m_pred.dynsym_name(elf, 1)
        with self.assertRaises(ValueError):
            m_wake.Elf(elf).dynsym_name(1)


if __name__ == "__main__":
    unittest.main()
