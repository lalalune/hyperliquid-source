import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import entry_tag_consumers_static  # noqa: E402
import field1_5_caller_args_static  # noqa: E402
import gate_checkers_static  # noqa: E402
import gate_postcheck_static  # noqa: E402

TARGETS = ((entry_tag_consumers_static, '_dynsym_name'), (field1_5_caller_args_static, 'dynsym_name'), (gate_checkers_static, 'dynsym_name'), (gate_postcheck_static, 'dynsym_name'),)


def _build_elf(custom_str_name=b".custom_dynstr", terminate=True):
    # Minimal 64-bit little-endian ELF with:
    # 0: SHT_NULL, 1: .shstrtab, 2: .dynsym (sh_link=3), 3: custom_str_name (SHT_STRTAB), 4: .dynstr (decoy)
    shstr = b"\x00.shstrtab\x00.dynsym\x00" + custom_str_name + b"\x00.dynstr\x00"
    off_shstr = 64
    real_str = b"\x00target_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_shstr + len(shstr)
    decoy_str = b"\x00decoy_wrong\x00"
    off_decoy = off_real + len(real_str)
    # 2 Elf64_Sym entries (24 bytes each): index 0 = null, index 1 = st_name=1
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    # Trailing sentinel bytes after sections (tests unbounded find/index!)
    trailer = b"TRAILING\x00"
    shoff = off_dynsym + len(dynsym) + len(trailer)

    n_shstr = shstr.index(b".shstrtab")
    n_dynsym = shstr.index(b".dynsym")
    n_real = shstr.index(custom_str_name)
    n_decoy = shstr.index(b".dynstr")

    def shdr(name, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = (
        shdr(0, 0, 0, 0, 0, 0)
        + shdr(n_shstr, 3, 0, 0, off_shstr, len(shstr))
        + shdr(n_dynsym, 11, 2, 0, off_dynsym, len(dynsym), link=3, entsize=24)
        + shdr(n_real, 3, 2, 0, off_real, len(real_str))
        + shdr(n_decoy, 3, 2, 0, off_decoy, len(decoy_str))
    )
    ehdr = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 5, 1)
    )
    return ehdr + shstr + real_str + decoy_str + dynsym + trailer + shdrs


class TestDynsymShLinkAndBoundedNul(unittest.TestCase):
    def test_follows_sh_link_and_bounds_string_table(self):
        elf_link = _build_elf(terminate=True)
        elf_unterm = _build_elf(terminate=False)
        for mod, fn_name in TARGETS:
            fn = getattr(mod, fn_name)
            self.assertEqual(fn(elf_link, 1), "target_sym", mod.__name__)
            with self.assertRaises(ValueError, msg=mod.__name__):
                fn(elf_unterm, 1)


    def test_gate_postcheck_slot_table_intact(self):
        self.assertTrue(hasattr(gate_postcheck_static, "SLOT_TABLE"))
        self.assertGreater(len(gate_postcheck_static.SLOT_TABLE), 0)
        self.assertTrue(hasattr(gate_postcheck_static, "slot_census"))

if __name__ == "__main__":
    unittest.main()
