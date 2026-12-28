import struct
import unittest
import node115_lockwait_caller_1site_resolver_twin as m


_REAL = b"\x00.shstrtab\x00.extra\x00"
_DECOY = b"\x00.decoy\x00"
_REAL_OFF = 64
_DECOY_OFF = _REAL_OFF + len(_REAL)


def _sh(name, typ, off, size, link=0):
    return struct.pack("<IIQQQQIIQQ", name, typ, 0, 0, off, size, link, 0, 1, 0)


def _build_elf64(e_shnum, e_shstrndx, headers):
    shoff = (_DECOY_OFF + len(_DECOY) + 7) & ~7
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHH", ehdr, 0x3A, 64, e_shnum, e_shstrndx)
    pad = bytes(shoff - (_DECOY_OFF + len(_DECOY)))
    return bytes(ehdr) + _REAL + _DECOY + pad + b"".join(headers)


class TestElf64ShnXindex(unittest.TestCase):
    def test_extended_e_shnum_zero_uses_sh0_size(self):
        # sh0_size=2 but a third header (.extra) is present in the
        # file: scanning headers to EOF instead of honouring
        # sh0_size would wrongly report .extra.
        img = _build_elf64(0, 1, [
            _sh(0, 0, 0, 2),
            _sh(1, 3, _REAL_OFF, len(_REAL)),
            _sh(11, 1, 0, 0),
        ])
        secs = m.sections(img)
        self.assertIn(".shstrtab", secs)
        self.assertEqual(secs[".shstrtab"][5], len(_REAL))
        self.assertNotIn(".extra", secs)

    def test_extended_e_shstrndx_shn_xindex_uses_sh0_link(self):
        # The real shstrtab is section 2 (sh0_link=2); section 1 is
        # a decoy string table. Defaulting SHN_XINDEX to index 1
        # (or taking the first SHT_STRTAB) reads names from the
        # decoy and loses .shstrtab.
        img = _build_elf64(3, 0xFFFF, [
            _sh(0, 0, 0, 0, link=2),
            _sh(11, 3, _DECOY_OFF, len(_DECOY)),
            _sh(1, 3, _REAL_OFF, len(_REAL)),
        ])
        secs = m.sections(img)
        self.assertIn(".shstrtab", secs)
        self.assertNotIn(".decoy", secs)

    def test_normal_elf64_headers_unchanged(self):
        img = _build_elf64(3, 1, [
            _sh(0, 0, 0, 0),
            _sh(1, 3, _REAL_OFF, len(_REAL)),
            _sh(11, 1, 0, 0),
        ])
        secs = m.sections(img)
        self.assertIn(".shstrtab", secs)
        self.assertIn(".extra", secs)


if __name__ == "__main__":
    unittest.main()
