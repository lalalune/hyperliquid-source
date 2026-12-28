import struct
import unittest
import node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18 as m


def _build_elf64(e_shnum, e_shstrndx, sh0_size=0, sh0_link=0):
    strtab = b"\x00.shstrtab\x00"
    str_off = 64
    shoff = 80
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHH", ehdr, 0x3A, 64, e_shnum, e_shstrndx)
    pad = bytes(shoff - (str_off + len(strtab)))
    sh0 = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, sh0_size, sh0_link, 0, 0, 0)
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0)
    return bytes(ehdr) + strtab + pad + sh0 + sh1


class TestElf64ShnXindex(unittest.TestCase):
    def test_extended_e_shnum_zero_uses_sh0_size(self):
        img = _build_elf64(e_shnum=0, e_shstrndx=1, sh0_size=2, sh0_link=0)
        secs = m.sections(img)
        self.assertIn(".shstrtab", secs)
        # Exact header, and no sections beyond the null section:
        # presence alone lets a wrong sh_offset/type or a phantom
        # extra section (off-by-one count) pass every case here.
        self.assertEqual(secs[".shstrtab"], (1, 3, 0, 0, 64, 11, 0, 0, 1, 0))
        self.assertEqual(set(secs) - {""}, {".shstrtab"})
        self.assertEqual(secs[".shstrtab"][5], 11)

    def test_extended_e_shstrndx_shn_xindex_uses_sh0_link(self):
        img = _build_elf64(e_shnum=2, e_shstrndx=0xFFFF, sh0_size=0, sh0_link=1)
        secs = m.sections(img)
        self.assertIn(".shstrtab", secs)
        # Exact header, and no sections beyond the null section:
        # presence alone lets a wrong sh_offset/type or a phantom
        # extra section (off-by-one count) pass every case here.
        self.assertEqual(secs[".shstrtab"], (1, 3, 0, 0, 64, 11, 0, 0, 1, 0))
        self.assertEqual(set(secs) - {""}, {".shstrtab"})

    def test_normal_elf64_headers_unchanged(self):
        img = _build_elf64(e_shnum=2, e_shstrndx=1)
        secs = m.sections(img)
        self.assertIn(".shstrtab", secs)
        # Exact header, and no sections beyond the null section:
        # presence alone lets a wrong sh_offset/type or a phantom
        # extra section (off-by-one count) pass every case here.
        self.assertEqual(secs[".shstrtab"], (1, 3, 0, 0, 64, 11, 0, 0, 1, 0))
        self.assertEqual(set(secs) - {""}, {".shstrtab"})


if __name__ == "__main__":
    unittest.main()
