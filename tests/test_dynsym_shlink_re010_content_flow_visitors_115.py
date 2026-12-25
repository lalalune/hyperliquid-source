import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_content_flow_115  # noqa: E402
import re010_content_lifecycle_115  # noqa: E402
import re010_content_map_seq_visitors_115  # noqa: E402
import re010_content_value_reader_115  # noqa: E402

MODS = (re010_content_flow_115, re010_content_lifecycle_115, re010_content_map_seq_visitors_115, re010_content_value_reader_115,)
PLT_VA = 0x1000
PLT_SLOT = 0x3000
GLOB_SLOT = 0x3008


def _build_elf(custom_str_name=b".custom_dynstr", terminate=True, sym_idx=1, sh_link=4):
    # Minimal 64-bit little-endian ELF with:
    # 0: SHT_NULL, 1: .shstrtab, 2: .plt (VA 0x1000), 3: .dynsym (sh_link=4),
    # 4: custom_str_name (SHT_STRTAB, non-zero VA), 5: .dynstr (decoy),
    # 6: .rela.dyn (GLOB_DAT for GLOB_SLOT), 7: .rela.plt (JUMP_SLOT for PLT_SLOT)
    shstr = (
        b"\x00.shstrtab\x00.plt\x00.dynsym\x00"
        + custom_str_name
        + b"\x00.dynstr\x00.rela.dyn\x00.rela.plt\x00"
    )
    off_shstr = 64
    disp = PLT_SLOT - (PLT_VA + 6)
    plt_bytes = b"\xff\x25" + struct.pack("<i", disp) + b"\x90\x90"
    off_plt = off_shstr + len(shstr)
    real_str = b"\x00target_sym\x00" if terminate else b"\x00unterminated"
    off_real = off_plt + len(plt_bytes)
    decoy_str = b"\x00decoy_wrong\x00"
    off_decoy = off_real + len(real_str)
    dynsym = b"\x00" * 24 + struct.pack("<IBBHQQ", 1, 0, 0, 0, 0, 0)
    off_dynsym = off_decoy + len(decoy_str)
    rela_dyn = struct.pack("<QQq", GLOB_SLOT, (sym_idx << 32) | 6, 0)
    off_rela_dyn = off_dynsym + len(dynsym)
    rela_plt = struct.pack("<QQq", PLT_SLOT, (sym_idx << 32) | 7, 0)
    off_rela_plt = off_rela_dyn + len(rela_dyn)
    trailer = b"TRAILING\x00"
    shoff = off_rela_plt + len(rela_plt) + len(trailer)

    n_shstr = shstr.index(b".shstrtab")
    n_plt = shstr.index(b".plt")
    n_dynsym = shstr.index(b".dynsym")
    n_real = shstr.index(custom_str_name)
    n_decoy = shstr.index(b".dynstr")
    n_rdyn = shstr.index(b".rela.dyn")
    n_rplt = shstr.index(b".rela.plt")

    def shdr(name, typ, flags, addr, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, link, 0, 1, entsize)

    shdrs = (
        shdr(0, 0, 0, 0, 0, 0)
        + shdr(n_shstr, 3, 0, 0, off_shstr, len(shstr))
        + shdr(n_plt, 1, 6, PLT_VA, off_plt, len(plt_bytes))
        + shdr(n_dynsym, 11, 2, 0x2000, off_dynsym, len(dynsym), link=sh_link, entsize=24)
        + shdr(n_real, 3, 2, 0x2100, off_real, len(real_str))
        + shdr(n_decoy, 3, 2, 0x2200, off_decoy, len(decoy_str))
        + shdr(n_rdyn, 4, 2, 0x2300, off_rela_dyn, len(rela_dyn), link=3, entsize=24)
        + shdr(n_rplt, 4, 2, 0x2400, off_rela_plt, len(rela_plt), link=3, entsize=24)
    )
    ehdr = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 8, 1)
    )
    return ehdr + shstr + plt_bytes + real_str + decoy_str + dynsym + rela_dyn + rela_plt + trailer + shdrs


def _make_img(mod, elf):
    img = mod.Image.__new__(mod.Image)
    img.data = elf
    img.secs = [s for s in mod.sections(elf) if s["type"] != 8 and s["address"] and s["size"]]
    img.by_name = {s["name"]: s for s in img.secs}
    img.relative = {}
    return img


class TestRe010DynsymShLink(unittest.TestCase):
    def test_follows_sh_link_and_bounds_string_table(self):
        elf_link = _build_elf(terminate=True)
        elf_unterm = _build_elf(terminate=False)
        elf_oob = _build_elf(terminate=True, sym_idx=9)
        elf_bad_link = _build_elf(terminate=True, sh_link=2)
        for mod in MODS:
            img_link = _make_img(mod, elf_link)
            img_unterm = _make_img(mod, elf_unterm)
            img_oob = _make_img(mod, elf_oob)
            img_bad_link = _make_img(mod, elf_bad_link)
            self.assertEqual(img_link.plt_symbol(PLT_VA), "target_sym", mod.__name__)
            with self.assertRaises(ValueError, msg=mod.__name__):
                img_unterm.plt_symbol(PLT_VA)
            with self.assertRaises(ValueError, msg=mod.__name__):
                img_oob.plt_symbol(PLT_VA)
            with self.assertRaises(ValueError, msg=mod.__name__):
                img_bad_link.plt_symbol(PLT_VA)
            self.assertEqual(mod.reloc_name(img_link, GLOB_SLOT), ("glob_dat", "target_sym"), mod.__name__)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.reloc_name(img_unterm, GLOB_SLOT)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.reloc_name(img_oob, GLOB_SLOT)
            with self.assertRaises(ValueError, msg=mod.__name__):
                mod.reloc_name(img_bad_link, GLOB_SLOT)


if __name__ == "__main__":
    unittest.main()
