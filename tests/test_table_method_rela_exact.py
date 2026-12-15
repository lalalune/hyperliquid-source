"""Fail-closed controls for table_method_static section lookups.

relocations()/dynsym_name()/address_as_data_count()/rip_refs()/
reference_census() used next(...) first-match lookups, so a
duplicated .rela.dyn/.dynsym/.dynstr/.text silently decided which
table/range pins the descriptor-table and memcpy bindings and the
reference census; section types were never checked, so an
SHT_NOBITS section was read at its file offset; and dynsym_name()
read past the .dynsym/.dynstr bounds, fabricating a symbol name.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import table_method_static as subject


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


def dynsym(name_off):
    return struct.pack('<IBBHQQ', name_off, 0, 0, 0, 0, 0)


class TableMethodRelaExactTest(unittest.TestCase):
    def test_valid_tables_are_read(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, (7 << 32) | 6, 0))),
                    ('.dynsym', 11, dynsym(1)),
                    ('.dynstr', 3, b'\0memcpy\0'),
                    ('.text', 1, b'\x90' * 16)])
        self.assertEqual(subject.relocations(data),
                         {0x2000: [(6, 7, 0)]})
        self.assertEqual(subject.dynsym_name(data, 0), 'memcpy')
        self.assertEqual(subject.rip_refs(data, subject.METHOD), [])

    def test_duplicate_rela_dyn_is_refused(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, 6, 0))),
                    ('.rela.dyn', 4, rela((0x2008, 8, subject.METHOD)))])
        with self.assertRaisesRegex(ValueError, r'exactly one \.rela\.dyn'):
            subject.relocations(data)
        with self.assertRaisesRegex(ValueError, r'exactly one \.rela\.dyn'):
            subject.address_as_data_count(data, subject.METHOD)

    def test_missing_wrong_type_truncated_rela_dyn(self):
        with self.assertRaisesRegex(ValueError, r'exactly one \.rela\.dyn'):
            subject.relocations(elf([('.text', 1, b'\x90' * 16)]))
        for typ in (8, 1):
            data = elf([('.rela.dyn', typ, rela((0x2000, 6, 0)))])
            with self.assertRaisesRegex(ValueError, 'SHT_RELA'):
                subject.relocations(data)
        data = elf([('.rela.dyn', 4, rela((0x2000, 6, 0)) + b'\x01')])
        with self.assertRaises(ValueError):
            subject.relocations(data)

    def test_duplicate_text_is_refused(self):
        # A second .text could hide rip-relative references to the
        # table/method behind the first section's census.
        data = elf([('.text', 1, b'\x90' * 16),
                    ('.text', 1, b'\x90' * 16)])
        with self.assertRaisesRegex(ValueError, r'exactly one \.text'):
            subject.rip_refs(data, subject.METHOD)
        with self.assertRaisesRegex(ValueError, r'exactly one \.text'):
            subject.reference_census(
                elf([('.rela.dyn', 4, rela((0x2000, 6, 0))),
                     ('.text', 1, b'\x90' * 16),
                     ('.text', 1, b'\x90' * 16)]))

    def test_missing_and_nobits_text_refused(self):
        with self.assertRaisesRegex(ValueError, r'exactly one \.text'):
            subject.rip_refs(elf([('.rela.dyn', 4, rela())]),
                             subject.METHOD)
        data = elf([('.text', 8, b'\x90' * 16)])
        with self.assertRaisesRegex(ValueError, 'SHT_PROGBITS'):
            subject.rip_refs(data, subject.METHOD)

    def test_dynsym_name_exactness(self):
        base = [('.dynsym', 11, dynsym(1)), ('.dynstr', 3, b'\0memcpy\0')]
        for extra in [('.dynsym', 11, dynsym(1)),
                      ('.dynstr', 3, b'\0evil\0')]:
            with self.assertRaisesRegex(ValueError, 'exactly one'):
                subject.dynsym_name(elf(base + [extra]), 0)
        with self.assertRaises(ValueError):
            subject.dynsym_name(elf(base), 5)
        data = elf([('.dynsym', 11, dynsym(99)),
                    ('.dynstr', 3, b'\0memcpy\0')])
        with self.assertRaises(ValueError):
            subject.dynsym_name(data, 0)
        data = elf([('.dynsym', 11, dynsym(1)),
                    ('.dynstr', 3, b'\0memcpy')])
        with self.assertRaises(ValueError):
            subject.dynsym_name(data, 0)
        data = elf([('.dynsym', 8, dynsym(1)),
                    ('.dynstr', 3, b'\0memcpy\0')])
        with self.assertRaisesRegex(ValueError, 'SHT_DYNSYM'):
            subject.dynsym_name(data, 0)


if __name__ == '__main__':
    unittest.main()
