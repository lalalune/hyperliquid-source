import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import display_name_path_115 as m_disp  # noqa: E402
import elf_index  # noqa: E402
import re010_claim_rewards_115 as m_claim  # noqa: E402
import re010_fee_trial_115 as m_fee  # noqa: E402
import re015_config_gate115 as m_gate  # noqa: E402


def _build_elf(terminate=True, sh_link=3):
    shstr = b"\x00.shstrtab\x00.dynsym\x00.custom_dynstr\x00.dynstr\x00.rela.dyn\x00.text\x00.got\x00"
    off_shstr = 64
    real_str = b"\x00linked_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    decoy_str = b"\x00decoy_sym\x00"
    off_decoy = off_real + len(real_str)
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    rela = struct.pack("<QQq", 0x9000, (1 << 32) | 6, 0)
    off_rela = off_dynsym + len(dynsym)
    # ff 15 <rel32> at 0x1000 targeting 0x9000: disp = 0x9000 - 0x1006 = 0x7ffa
    text = b"\xff\x15" + struct.pack("<i", 0x9000 - 0x1006) + b"\x90" * 10
    off_text = off_rela + len(rela)
    got = b"\x00" * 16
    off_got = off_text + len(text)
    shoff = off_got + len(got)

    def shdr(name_off, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = b"".join([
        shdr(0, 0, 0, 0, 0, 0),
        shdr(shstr.index(b".shstrtab"), 3, 0, 0, off_shstr, len(shstr)),
        shdr(shstr.index(b".dynsym"), 11, 2, 0x2000, off_dynsym, len(dynsym), link=sh_link, entsize=24),
        shdr(shstr.index(b".custom_dynstr"), 3, 2, 0x3000, off_real, len(real_str)),
        shdr(shstr.index(b".dynstr"), 3, 2, 0x4000, off_decoy, len(decoy_str)),
        shdr(shstr.index(b".rela.dyn"), 4, 2, 0x5000, off_rela, len(rela), link=2, entsize=24),
        shdr(shstr.index(b".text"), 1, 6, 0x1000, off_text, len(text)),
        shdr(shstr.index(b".got"), 1, 3, 0x9000, off_got, len(got)),
    ])
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 8, 1)
    return bytes(ehdr) + shstr + real_str + decoy_str + dynsym + rela + text + got + shdrs


class TestDynsymShlinkImageRelocMethods(unittest.TestCase):
    def _prep(self, data):
        secs = elf_index.sections(data)
        rela_sec = next(s for s in secs if s["name"] == ".rela.dyn")
        rela_off = rela_sec["offset"]
        return secs, rela_off

    def test_follows_sh_link_all_four(self):
        data = _build_elf(terminate=True, sh_link=3)
        secs, rela_off = self._prep(data)

        # 1) re010_claim_rewards_115
        im1 = m_claim.Image.__new__(m_claim.Image)
        im1.data, im1.secs = data, secs
        im1.relocations = [(0x9000, (1 << 32) | 6, 0, rela_off)]
        im1.owner = lambda s, e: None
        self.assertEqual(im1.imported(0x1000)[3], "linked_sym")

        # 2) re010_fee_trial_115
        im2 = m_fee.Image.__new__(m_fee.Image)
        im2.data, im2.secs = data, secs
        im2.relocations = {0x9000: ((1 << 32) | 6, 0, rela_off)}
        self.assertEqual(im2.dynamic_import(0x9000)[0], "linked_sym")

        # 3) re015_config_gate115
        im3 = m_gate.Image.__new__(m_gate.Image)
        im3.data, im3.secs = data, secs
        im3.byname = {s["name"]: s for s in secs}
        im3.relocations = {0x9000: (rela_off, 6, 1, 0)}
        self.assertEqual(im3.dyn_symbol(0x9000), "linked_sym")

        # 4) display_name_path_115
        im4 = m_disp.Image.__new__(m_disp.Image)
        im4.data, im4.sections = data, secs
        res = m_disp.relocations(im4)
        self.assertEqual(res[0x9000][3], "linked_sym")

    def test_rejects_bad_sh_link(self):
        bad = _build_elf(terminate=True, sh_link=2)
        secs, rela_off = self._prep(bad)

        im1 = m_claim.Image.__new__(m_claim.Image)
        im1.data, im1.secs = bad, secs
        im1.relocations = [(0x9000, (1 << 32) | 6, 0, rela_off)]
        im1.owner = lambda s, e: None
        with self.assertRaises(ValueError):
            im1.imported(0x1000)

        im2 = m_fee.Image.__new__(m_fee.Image)
        im2.data, im2.secs = bad, secs
        im2.relocations = {0x9000: ((1 << 32) | 6, 0, rela_off)}
        with self.assertRaises(ValueError):
            im2.dynamic_import(0x9000)

        im3 = m_gate.Image.__new__(m_gate.Image)
        im3.data, im3.secs = bad, secs
        im3.byname = {s["name"]: s for s in secs}
        im3.relocations = {0x9000: (rela_off, 6, 1, 0)}
        with self.assertRaises(m_gate.EvidenceError):
            im3.dyn_symbol(0x9000)

        im4 = m_disp.Image.__new__(m_disp.Image)
        im4.data, im4.sections = bad, secs
        with self.assertRaises(ValueError):
            m_disp.relocations(im4)


if __name__ == "__main__":
    unittest.main()
