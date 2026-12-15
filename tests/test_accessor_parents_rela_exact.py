import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from accessor_parents import header_bases, relocations


def elf(sections):
    """Minimal ELF64-LE image: [(name, type, payload)] plus .shstrtab."""
    names = b'\0'
    offsets = {}
    for name, _typ, _payload in sections:
        offsets[name] = len(names)
        names += name.encode() + b'\0'
    shstr_name = len(names)
    names += b'.shstrtab\0'
    body = bytearray(b'\x7fELF\x02\x01' + b'\0' * 58)
    rows = [(0, 0, 0, 0, 0)]
    for name, typ, payload in sections:
        off = len(body)
        body += payload
        rows.append((offsets[name], typ, 0x1000 + off, off, len(payload)))
    shstr_off = len(body)
    body += names
    rows.append((shstr_name, 3, 0, shstr_off, len(names)))
    shoff = len(body)
    for name_off, typ, addr, off, size in rows:
        body += struct.pack('<IIQQQQIIQQ', name_off, typ, 0, addr, off,
                            size, 0, 0, 1, 0)
    struct.pack_into('<Q', body, 40, shoff)
    struct.pack_into('<HHH', body, 58, 64, len(rows), len(rows) - 1)
    return bytes(body)


def rela(*entries):
    return b''.join(struct.pack('<QQq', off, info, addend)
                    for off, info, addend in entries)


class AccessorParentsRelaExactTest(unittest.TestCase):
    def test_valid_rela_dyn_is_read(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, 0x3000)))])
        self.assertEqual(relocations(data),
                         {'map': {0x2000: {'type': 8, 'addend': 0x3000}}})

    def test_duplicate_rela_dyn_section_is_refused(self):
        # next() took the first .rela.dyn and silently dropped every
        # relocation in the second, so parent headers could be pinned
        # from a partial relocation map.
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, 0x3000))),
                    ('.rela.dyn', 4, rela((0x2008, 8, 0x4000)))])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_missing_rela_dyn_is_a_value_error(self):
        data = elf([('.data.rel.ro', 1, b'\0' * 8)])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_nobits_rela_dyn_is_refused(self):
        # SHT_NOBITS occupies no file bytes; reading its offset returns
        # unrelated bytes as relocation records.
        data = elf([('.rela.dyn', 8, rela((0x2000, 8, 0x3000)))])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_truncated_rela_record_is_refused(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, 0x3000)) + b'\x01')])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_duplicate_relocation_offset_is_refused(self):
        # The map is keyed by offset, so a second record at the same
        # slot silently replaced the first -- including hiding a
        # RELATIVE record behind a later non-RELATIVE one.
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, 0x3000),
                                          (0x2000, 1, 0)))])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_duplicate_data_rel_ro_section_is_refused(self):
        data = elf([('.data.rel.ro', 1, b''), ('.data.rel.ro', 1, b'')])
        with self.assertRaises(ValueError):
            header_bases({'map': {}}, data, {})


if __name__ == '__main__':
    unittest.main()
