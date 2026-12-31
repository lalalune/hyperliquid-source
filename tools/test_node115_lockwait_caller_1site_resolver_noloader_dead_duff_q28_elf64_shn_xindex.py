import struct
import unittest
import node115_lockwait_caller_1site_resolver_noloader_dead_duff_q28 as m


def _build_elf64(e_shnum, e_shstrndx, sh0_size=0, sh0_link=0,
                 extra=False, decoy=False):
    strtab = b"\x00.shstrtab\x00"
    decoytab = b"\x00.decoy\x00"
    str_off = 64
    decoy_off = str_off + len(strtab)
    shoff = (decoy_off + len(decoytab) + 7) & ~7
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHH", ehdr, 0x3A, 64, e_shnum, e_shstrndx)
    pad = bytes(shoff - (decoy_off + len(decoytab)))
    sh0 = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, sh0_size, sh0_link, 0, 0, 0)
    if decoy:
        # Section 1 is a decoy string table; the real .shstrtab is
        # section 2, reachable only via sh0_link. A parser defaulting
        # SHN_XINDEX to section 1 names everything from the decoy.
        sh1 = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, decoy_off, len(decoytab), 0, 0, 1, 0)
        sh2 = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0)
        headers = sh0 + sh1 + sh2
    elif extra:
        # A third header past the extended count: a parser scanning
        # every header in the file lets it overwrite .shstrtab.
        sh1 = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0)
        sh2 = struct.pack("<IIQQQQIIQQ", 1, 1, 0, 0, 0, 0, 0, 0, 1, 0)
        headers = sh0 + sh1 + sh2
    else:
        sh1 = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0)
        headers = sh0 + sh1
    return bytes(ehdr) + strtab + decoytab + pad + headers


class TestElf64ShnXindex(unittest.TestCase):
    def test_extended_e_shnum_zero_uses_sh0_size(self):
        img = _build_elf64(e_shnum=0, e_shstrndx=1, sh0_size=2, sh0_link=0, extra=True)
        secs = m.sections(img)
        self.assertIn(".shstrtab", secs)
        self.assertEqual(secs[".shstrtab"][5], 11)

    def test_extended_e_shstrndx_shn_xindex_uses_sh0_link(self):
        img = _build_elf64(e_shnum=3, e_shstrndx=0xFFFF, sh0_size=0, sh0_link=2, decoy=True)
        secs = m.sections(img)
        self.assertIn(".shstrtab", secs)

    def test_normal_elf64_headers_unchanged(self):
        img = _build_elf64(e_shnum=2, e_shstrndx=1)
        secs = m.sections(img)
        self.assertIn(".shstrtab", secs)


if __name__ == "__main__":
    unittest.main()
