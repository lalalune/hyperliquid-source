import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_context_memory_log115  # noqa: E402
import re11_sstore_gas115  # noqa: E402
import re11_stack_control115  # noqa: E402
import re11_storage_account_extcodecopy115  # noqa: E402

MODS = (re11_context_memory_log115, re11_sstore_gas115, re11_stack_control115, re11_storage_account_extcodecopy115,)
SLOT_VA = 0x3000


def _build_elf(custom_str_name=b".custom_dynstr", terminate=True, sym_idx=1, sh_link=4):
    # Minimal 64-bit little-endian ELF with:
    # 0: SHT_NULL, 1: .shstrtab, 2: .text, 3: .dynsym (sh_link=4),
    # 4: custom_str_name (SHT_STRTAB), 5: .dynstr (decoy), 6: .rela.dyn
    shstr = (
        b"\x00.shstrtab\x00.text\x00.dynsym\x00"
        + custom_str_name
        + b"\x00.dynstr\x00.rela.dyn\x00"
    )
    off_shstr = 64
    text_bytes = b"\x90" * 16
    off_text = off_shstr + len(shstr)
    real_str = b"\x00target_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_text + len(text_bytes)
    decoy_str = b"\x00decoy_wrong\x00"
    off_decoy = off_real + len(real_str)
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    # One R_X86_64_GLOB_DAT (type 6) relocation for SLOT_VA referencing sym_idx
    rela_dyn = struct.pack("<QQq", SLOT_VA, (sym_idx << 32) | 6, 0)
    off_rela = off_dynsym + len(dynsym)
    trailer = b"TRAILING\x00"
    shoff = off_rela + len(rela_dyn) + len(trailer)

    n_shstr = shstr.index(b".shstrtab")
    n_text = shstr.index(b".text")
    n_dynsym = shstr.index(b".dynsym")
    n_real = shstr.index(custom_str_name)
    n_decoy = shstr.index(b".dynstr")
    n_rela = shstr.index(b".rela.dyn")

    def shdr(name, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = (
        shdr(0, 0, 0, 0, 0, 0)
        + shdr(n_shstr, 3, 0, 0, off_shstr, len(shstr))
        + shdr(n_text, 1, 6, 0x1000, off_text, len(text_bytes))
        + shdr(n_dynsym, 11, 2, 0, off_dynsym, len(dynsym), link=sh_link, entsize=24)
        + shdr(n_real, 3, 2, 0, off_real, len(real_str))
        + shdr(n_decoy, 3, 2, 0, off_decoy, len(decoy_str))
        + shdr(n_rela, 4, 2, 0, off_rela, len(rela_dyn), link=3, entsize=24)
    )
    ehdr = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 7, 1)
    )
    return ehdr + shstr + text_bytes + real_str + decoy_str + dynsym + rela_dyn + trailer + shdrs


class TestImportNameDynsymShLink(unittest.TestCase):
    def test_follows_sh_link_and_bounds_string_table(self):
        elf_link = _build_elf(terminate=True)
        elf_unterm = _build_elf(terminate=False)
        elf_oob_sym = _build_elf(terminate=True, sym_idx=9)
        elf_bad_link = _build_elf(terminate=True, sh_link=2)
        for mod in MODS:
            img = mod.Image(elf_link, check=False)
            self.assertEqual(img.import_name(SLOT_VA), "target_sym", mod.__name__)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.Image(elf_unterm, check=False).import_name(SLOT_VA)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.Image(elf_oob_sym, check=False).import_name(SLOT_VA)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.Image(elf_bad_link, check=False).import_name(SLOT_VA)


if __name__ == "__main__":
    unittest.main()
