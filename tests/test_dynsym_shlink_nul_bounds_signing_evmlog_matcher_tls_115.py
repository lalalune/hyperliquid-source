import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_signing_digest_115 as m_act  # noqa: E402
import elf_index  # noqa: E402
import evm_log_opcodes_115 as m_evm  # noqa: E402
import re010_action_type_matcher_115 as m_re10  # noqa: E402
import tls_value_object_static as m_tls  # noqa: E402


def _build_elf(terminate=True, sh_link=3, oob_name=False):
    shstr = b"\x00.shstrtab\x00.dynsym\x00.custom_dynstr\x00.dynstr\x00.rela.dyn\x00.rela.plt\x00"
    off_shstr = 64
    real_str = b"\x00linked_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    gap = b"LEAK\x00"
    decoy_str = b"\x00decoy_sym\x00"
    off_decoy = off_real + len(real_str) + len(gap)
    st_name = len(real_str) if oob_name else 1
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", st_name, 0x12, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    rela = struct.pack("<QQq", 0x9000, (1 << 32) | 6, 0)
    off_rela = off_dynsym + len(dynsym)
    shoff = off_rela + len(rela)

    def shdr(name_off, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name_off, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = b"".join([
        shdr(0, 0, 0, 0, 0, 0),
        shdr(shstr.index(b".shstrtab"), 3, 0, 0, off_shstr, len(shstr)),
        shdr(shstr.index(b".dynsym"), 11, 2, 0x1000, off_dynsym, len(dynsym), link=sh_link, entsize=24),
        shdr(shstr.index(b".custom_dynstr"), 3, 2, 0x2000, off_real, len(real_str)),
        shdr(shstr.index(b".dynstr"), 3, 2, 0x3000, off_decoy, len(decoy_str)),
        shdr(shstr.index(b".rela.dyn"), 4, 2, 0x4000, off_rela, len(rela), link=2, entsize=24),
        shdr(shstr.index(b".rela.plt"), 4, 2, 0x5000, off_rela, 0, link=2, entsize=24),
    ])
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 7, 1)
    return bytes(ehdr) + shstr + real_str + gap + decoy_str + dynsym + rela + shdrs


class _ActImg:
    def __init__(self, blob):
        self.blob = blob
        self.sections = elf_index.sections(blob)
        self.named = {s["name"]: s for s in self.sections}

    def relocations(self):
        return [(0x9000, 6, 0, 1)]


class TestDynsymShlinkAndBoundedNulBatch(unittest.TestCase):
    def test_follows_sh_link_all_four(self):
        data = _build_elf(terminate=True, sh_link=3)
        secs = elf_index.sections(data)
        self.assertEqual(m_act.glob_dat_names(_ActImg(data)), {0x9000: "linked_sym"})

        ev = m_evm.Image.__new__(m_evm.Image)
        ev.data, ev.secs, ev.imports = data, secs, {0x9000: 1}
        self.assertEqual(ev.import_name(0x9000), "linked_sym")

        r10 = m_re10.Image.__new__(m_re10.Image)
        r10.data, r10.secs, r10.by_name = data, secs, {s["name"]: s for s in secs}
        self.assertEqual(r10.symbol_name(1), "linked_sym")

        _, sym_name = m_tls.relocations(data)
        self.assertEqual(sym_name(1), "linked_sym")

    def test_rejects_unterminated_oob_and_bad_shlink(self):
        for bad in (
            _build_elf(terminate=False, sh_link=3),
            _build_elf(terminate=True, sh_link=3, oob_name=True),
            _build_elf(terminate=True, sh_link=2),
        ):
            secs = elf_index.sections(bad)
            with self.assertRaises(ValueError):
                m_act.glob_dat_names(_ActImg(bad))
            ev = m_evm.Image.__new__(m_evm.Image)
            ev.data, ev.secs, ev.imports = bad, secs, {0x9000: 1}
            with self.assertRaises(ValueError):
                ev.import_name(0x9000)
            r10 = m_re10.Image.__new__(m_re10.Image)
            r10.data, r10.secs, r10.by_name = bad, secs, {s["name"]: s for s in secs}
            with self.assertRaises(ValueError):
                r10.symbol_name(1)
            with self.assertRaises(ValueError):
                _, sn = m_tls.relocations(bad)
                sn(1)


if __name__ == "__main__":
    unittest.main()
