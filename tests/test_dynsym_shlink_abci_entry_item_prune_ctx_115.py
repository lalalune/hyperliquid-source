import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import elf_index  # noqa: E402
import abci_entry_checkpoint115  # noqa: E402
import abci_item_prep115  # noqa: E402
import abci_prune_path115  # noqa: E402
import abci_context_result115  # noqa: E402

TARGETS = ((abci_entry_checkpoint115, 'dynamic_symbol'), (abci_item_prep115, 'dynamic_symbol'), (abci_prune_path115, 'dynamic_symbol'), (abci_context_result115, 'symbol_name'),)


def _build_elf(custom_str_name=b".custom_dynstr", terminate=True, sh_link=3):
    # 0: SHT_NULL, 1: .shstrtab, 2: .dynsym (sh_link=sh_link), 3: custom_str_name (SHT_STRTAB), 4: .dynstr (decoy)
    shstr = b"\x00.shstrtab\x00.dynsym\x00" + custom_str_name + b"\x00.dynstr\x00"
    off_shstr = 64
    real_str = b"\x00target_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    decoy_str = b"\x00decoy_wrong\x00"
    off_decoy = off_real + len(real_str)
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    trailer = b"TRAILING\x00"
    shoff = off_dynsym + len(dynsym) + len(trailer)

    def shdr(name, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = (
        shdr(0, 0, 0, 0, 0, 0)
        + shdr(shstr.index(b".shstrtab"), 3, 0, 0, off_shstr, len(shstr))
        + shdr(shstr.index(b".dynsym"), 11, 2, 0x1000, off_dynsym, len(dynsym), link=sh_link, entsize=24)
        + shdr(shstr.index(custom_str_name), 3, 2, 0x1100, off_real, len(real_str))
        + shdr(shstr.index(b".dynstr"), 3, 2, 0x1200, off_decoy, len(decoy_str))
    )
    ehdr = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 5, 1)
    )
    return ehdr + shstr + real_str + decoy_str + dynsym + trailer + shdrs


class TestDynsymShLinkSelection(unittest.TestCase):
    def test_follows_sh_link_and_rejects_invalid_link_or_unterminated(self):
        elf_good = _build_elf(terminate=True, sh_link=3)
        secs_good = elf_index.sections(elf_good)
        elf_unterm = _build_elf(terminate=False, sh_link=3)
        secs_unterm = elf_index.sections(elf_unterm)
        elf_bad_link = _build_elf(terminate=True, sh_link=2)
        secs_bad_link = elf_index.sections(elf_bad_link)
        for mod, fn_name in TARGETS:
            fn = getattr(mod, fn_name)
            self.assertEqual(fn(elf_good, secs_good, 1), "target_sym", mod.__name__)
            with self.assertRaises(ValueError, msg=mod.__name__):
                fn(elf_unterm, secs_unterm, 1)
            with self.assertRaises(ValueError, msg=mod.__name__):
                fn(elf_bad_link, secs_bad_link, 1)


if __name__ == "__main__":
    unittest.main()
