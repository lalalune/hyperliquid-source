import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import abci_ring_growth115 as m_ring  # noqa: E402
import abci_row_repr115 as m_row  # noqa: E402
import abci_snapshot_handoff115 as m_snap  # noqa: E402
import abci_tree_cursor115 as m_tree  # noqa: E402
import elf_index  # noqa: E402


def _build_elf(terminate=True, sh_link=3):
    shstr = b"\x00.shstrtab\x00.dynsym\x00.custom_dynstr\x00.dynstr\x00.rela.dyn\x00.got\x00"
    off_shstr = 64
    real_str = b"\x00memcpy\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    decoy_str = b"\x00decoy_sym\x00"
    off_decoy = off_real + len(real_str)
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    rela = struct.pack("<QQq", 0x64df508, (1 << 32) | 6, 0)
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
        shdr(shstr.index(b".got"), 1, 3, 0x64df508, off_got, len(got)),
    ])
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 7, 1)
    return bytes(ehdr) + shstr + real_str + decoy_str + dynsym + rela + got + shdrs


class TestDynsymShlinkAbciBatch(unittest.TestCase):
    def test_follows_sh_link_all_four(self):
        data = _build_elf(terminate=True, sh_link=3)
        secs = elf_index.sections(data)
        rows = m_ring.relocation_records(data, secs, [("copy", "s", 0x64df508, 6, 0, "memcpy")])
        self.assertEqual(rows[0][7], "memcpy")
        r2 = m_row.relocations(data, secs, {0x64df508: (6, "memcpy")})
        self.assertEqual(r2[0x64df508]["symbol_name"], "memcpy")
        r3 = m_snap.dynamic_copy_anchor(data, secs, [(0x64df508, (1 << 32) | 6, 0)])
        self.assertEqual(r3[-1], "memcpy")
        r4 = m_tree.symbol_relocation(data, secs, 0x64df508, "memcpy")
        self.assertEqual(r4["symbol"], "memcpy")

    def test_rejects_bad_sh_link(self):
        bad = _build_elf(terminate=True, sh_link=2)
        secs = elf_index.sections(bad)
        with self.assertRaises(ValueError):
            m_ring.relocation_records(bad, secs, [("copy", "s", 0x64df508, 6, 0, "memcpy")])
        with self.assertRaises(ValueError):
            m_row.relocations(bad, secs, {0x64df508: (6, "memcpy")})
        with self.assertRaises(ValueError):
            m_snap.dynamic_copy_anchor(bad, secs, [(0x64df508, (1 << 32) | 6, 0)])
        with self.assertRaises(ValueError):
            m_tree.symbol_relocation(bad, secs, 0x64df508, "memcpy")


if __name__ == "__main__":
    unittest.main()
