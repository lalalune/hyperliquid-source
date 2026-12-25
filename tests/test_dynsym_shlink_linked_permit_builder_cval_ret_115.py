import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import abci_linked_commit115 as m_abci  # noqa: E402
import elf_index  # noqa: E402
import evm_permit_routing115 as m_evm  # noqa: E402
import node115_builder_approval as m_bld  # noqa: E402
import re010_cvalidator_unregister_115 as m_cval  # noqa: E402
import re21_return_data115 as m_ret  # noqa: E402


def _build_elf(custom_str_name=b".custom_dynstr", terminate=True, sh_link=3):
    shstr = b"\x00.shstrtab\x00.dynsym\x00" + custom_str_name + b"\x00.dynstr\x00"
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
        shdr(shstr.index(custom_str_name), 3, 2, 0x2000, off_real, len(real_str)),
        shdr(shstr.index(b".dynstr"), 3, 2, 0x3000, off_decoy, len(decoy_str)),
    ])
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 5, 1)
    return bytes(ehdr) + shstr + real_str + decoy_str + dynsym + shdrs


def _call_one(mod, data, secs):
    if mod is m_abci:
        res = mod.symbol_name(data, secs, 1)
        return res[0] if isinstance(res, tuple) else res
    if mod is m_evm:
        res = mod.dynamic_symbol(data, secs, 1)
        return res["name"] if isinstance(res, dict) else (res[0] if isinstance(res, tuple) else res)
    if mod is m_bld:
        return mod.dynamic_symbol_name(data, secs, 1)
    if mod is m_cval:
        res = mod.dynamic_symbol(data, secs, 1)
        return res[0] if isinstance(res, tuple) else res
    if mod is m_ret:
        return mod.symbol_name(data, secs, (1 << 32) | 6)
    raise AssertionError(mod)


MODS = (m_abci, m_evm, m_bld, m_cval, m_ret)


class TestDynsymShlinkStandaloneBatch(unittest.TestCase):
    def test_follows_dynsym_sh_link(self):
        data = _build_elf(sh_link=3)
        secs = elf_index.sections(data)
        for mod in MODS:
            self.assertEqual(_call_one(mod, data, secs), "target_sym", mod.__name__)

    def test_rejects_invalid_sh_link_and_unterminated(self):
        bad_link = _build_elf(sh_link=2)
        secs_bad = elf_index.sections(bad_link)
        unterm = _build_elf(terminate=False, sh_link=3)
        secs_unterm = elf_index.sections(unterm)
        for mod in MODS:
            with self.assertRaises(ValueError, msg=mod.__name__):
                _call_one(mod, bad_link, secs_bad)
            with self.assertRaises(ValueError, msg=mod.__name__):
                _call_one(mod, unterm, secs_unterm)


if __name__ == "__main__":
    unittest.main()
