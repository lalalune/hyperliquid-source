import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from extended_error_slots import census, relocations


def elf(sections):
    """Minimal ELF64-LE image: [(name, type, payload)] plus .shstrtab."""
    names = b'\0'
    offsets = {}
    for name, _typ, _payload in sections:
        if name not in offsets:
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


class ExtendedErrorSlotsRelaExactTest(unittest.TestCase):
    def test_valid_tables_are_read(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, 0x3000),
                                          (0x2008, 1, 0))),
                    ('.rela.plt', 4, rela((0x2010, 8, 0x4000)))])
        self.assertEqual(relocations(data),
                         {0x2000: 0x3000, 0x2010: 0x4000})

    def test_duplicate_rela_dyn_section_is_refused(self):
        # secs={name: s} is last-wins, so the first .rela.dyn was
        # silently dropped and slots could be pinned from a partial
        # relocation map.
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, 0x3000))),
                    ('.rela.dyn', 4, rela((0x2008, 8, 0x4000))),
                    ('.rela.plt', 4, b'')])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_duplicate_rela_plt_section_is_refused(self):
        data = elf([('.rela.dyn', 4, b''),
                    ('.rela.plt', 4, rela((0x2000, 8, 0x3000))),
                    ('.rela.plt', 4, rela((0x2008, 8, 0x4000)))])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_missing_rela_plt_is_a_value_error(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, 0x3000)))])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_nobits_rela_dyn_is_refused(self):
        # SHT_NOBITS occupies no file bytes; reading its offset returns
        # unrelated bytes as relocation records.
        data = elf([('.rela.dyn', 8, rela((0x2000, 8, 0x3000))),
                    ('.rela.plt', 4, b'')])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_truncated_rela_record_is_refused(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, 0x3000)) + b'\x01'),
                    ('.rela.plt', 4, b'')])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_duplicate_relative_slot_is_refused(self):
        # The map is keyed by slot, so a second RELATIVE record at the
        # same slot (here across .rela.dyn/.rela.plt) silently replaced
        # the vtable target the census pins.
        data = elf([('.rela.dyn', 4, rela((0x2000, 8, 0x3000))),
                    ('.rela.plt', 4, rela((0x2000, 8, 0x4000)))])
        with self.assertRaises(ValueError):
            relocations(data)

    def test_duplicate_text_section_is_refused(self):
        # census() took the first .text, so a duplicate silently
        # decided which range a drop body must fall inside to count
        # as a sane vtable.
        data = elf([('.text', 1, b'\xc3'), ('.text', 1, b'\xc3')])
        with self.assertRaises(ValueError):
            census(data, {}, {})

    def test_missing_text_is_a_value_error(self):
        data = elf([('.rela.dyn', 4, b'')])
        with self.assertRaises(ValueError):
            census(data, {}, {})


if __name__ == '__main__':
    unittest.main()
