import importlib.util
import os
import struct
import sys
import types
import unittest

STEM = 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18'
sys.modules.setdefault("node115_prior_corpus", types.ModuleType("node115_prior_corpus"))
_path = os.path.join(os.path.dirname(__file__), "..", "tools", STEM + ".py")
_spec = importlib.util.spec_from_file_location(STEM, _path)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def elf(types_by_name=None):
    types_by_name = types_by_name or {}
    names = ["", ".text", ".rela.dyn", ".rela.plt", ".bss", ".eh_frame",
             ".shstrtab"]
    shstr = b"\x00"
    name_off = {"": 0}
    for name in names[1:]:
        name_off[name] = len(shstr)
        shstr += name.encode() + b"\x00"
    default = {".text": 1, ".rela.dyn": 4, ".rela.plt": 4, ".bss": 8,
                ".eh_frame": 1, ".shstrtab": 3}
    data = bytearray(0x2000)
    data[:4] = b"\x7fELF"
    data[4], data[5], data[6] = 2, 1, 1
    struct.pack_into("<HI", data, 18, 62, 1)
    struct.pack_into("<Q", data, 0x28, 0x1900)
    struct.pack_into("<H", data, 0x34, 64)
    struct.pack_into("<HHH", data, 0x3A, 64, len(names), len(names) - 1)
    data[0x1800:0x1800 + len(shstr)] = shstr
    rows = [
        ("", 0, 0, 0, 0, 0),
        (".text", 0x401000, 0x1000, 16, 0, 0),
        (".rela.dyn", 0x402000, 0x1100, 24, 0, 24),
        (".rela.plt", 0x402100, 0x1200, 24, 0, 24),
        (".bss", 0x403000, 0x1300, 16, 0, 0),
        (".eh_frame", 0x404000, 0x1400, 16, 0, 0),
        (".shstrtab", 0, 0x1800, len(shstr), 0, 0),
    ]
    for i, (name, addr, off, size, link, entsize) in enumerate(rows):
        typ = types_by_name.get(name, default.get(name, 0))
        struct.pack_into("<IIQQQQIIQQ", data, 0x1900 + i * 64,
                         name_off[name], typ, 0, addr, off, size,
                         link, 0, 8 if name else 0, entsize)
    return bytes(data)


def sections_of(data):
    fn = getattr(mod, "sections", None) or mod._elf_sections
    result = fn(data)
    if isinstance(result, tuple):
        result = result[1]
    return result


class SectionTypeTest(unittest.TestCase):
    def test_correct_types_accepted(self):
        self.assertIn(".text", sections_of(elf()))

    def test_wrong_section_types_rejected(self):
        # .text as SHT_NOBITS occupies no file bytes, so the bytes the
        # verifier reads as code would not be the section's contents;
        # .rela.dyn as PROGBITS and .bss as PROGBITS likewise break
        # the identity the census/.bss checks rely on.
        for name, typ in ((".text", 8), (".rela.dyn", 1),
                          (".rela.plt", 1), (".bss", 1),
                          (".eh_frame", 8)):
            with self.subTest(name=name, typ=typ):
                with self.assertRaises(ValueError):
                    sections_of(elf({name: typ}))


if __name__ == "__main__":
    unittest.main()
