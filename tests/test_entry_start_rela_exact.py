"""Fail-closed controls for entry_start_static section lookups.

relocations()/dynsym_name() used next(...) first-match lookups, so a
duplicated .rela.dyn/.dynsym/.dynstr silently decided which table
pins the __libc_start_main GLOB_DAT binding; the section type was
never checked, so an SHT_NOBITS/non-SHT_RELA section was read at its
file offset; duplicate r_offset records collapsed last-wins in the
dict; and dynsym_name() read past the .dynsym/.dynstr bounds,
fabricating a symbol name from unrelated bytes.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import entry_start_static as subject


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


class EntryStartRelaExactTest(unittest.TestCase):
    def test_valid_tables_are_read(self):
        data = elf([('.rela.dyn', 4, rela((0x2000, (3 << 32) | 6, 0))),
                    ('.dynsym', 11, dynsym(0) + dynsym(1)),
                    ('.dynstr', 3, b'\0__libc_start_main\0')])
        self.assertEqual(subject.relocations(data),
                         {0x2000: ((3 << 32) | 6, 0)})
        self.assertEqual(subject.dynsym_name(data, 1),
                         '__libc_start_main')

    def test_duplicate_rela_dyn_is_refused(self):
        # First-match read only table one; a second table carrying a
        # different binding for the same slot was silently ignored.
        data = elf([('.rela.dyn', 4, rela((0x2000, 6, 0))),
                    ('.rela.dyn', 4, rela((0x2000, 8, 0x3000)))])
        with self.assertRaisesRegex(ValueError, r'exactly one \.rela\.dyn'):
            subject.relocations(data)

    def test_missing_and_wrong_type_rela_dyn_are_value_errors(self):
        with self.assertRaisesRegex(ValueError, r'exactly one \.rela\.dyn'):
            subject.relocations(elf([('.text', 1, b'\x90' * 16)]))
        for typ in (8, 1):  # SHT_NOBITS, SHT_PROGBITS
            data = elf([('.rela.dyn', typ, rela((0x2000, 6, 0)))])
            with self.assertRaisesRegex(ValueError, 'SHT_RELA'):
                subject.relocations(data)

    def test_duplicate_r_offset_and_truncated_record_refused(self):
        data = elf([('.rela.dyn', 4,
                     rela((0x2000, 6, 0), (0x2000, 8, 0x3000)))])
        with self.assertRaisesRegex(ValueError, 'duplicate relocation'):
            subject.relocations(data)
        data = elf([('.rela.dyn', 4, rela((0x2000, 6, 0)) + b'\x01')])
        with self.assertRaises(ValueError):
            subject.relocations(data)

    def test_duplicate_dynsym_or_dynstr_is_refused(self):
        base = [('.dynsym', 11, dynsym(1)), ('.dynstr', 3, b'\0memcpy\0')]
        for extra in [('.dynsym', 11, dynsym(1)),
                      ('.dynstr', 3, b'\0evil\0')]:
            with self.assertRaisesRegex(ValueError, 'exactly one'):
                subject.dynsym_name(elf(base + [extra]), 0)

    def test_dynsym_name_bounds_are_enforced(self):
        # Index past .dynsym, name offset past .dynstr, and an
        # unterminated name spilling past .dynstr must not fabricate
        # a name from the bytes that follow the section.
        data = elf([('.dynsym', 11, dynsym(1)),
                    ('.dynstr', 3, b'\0memcpy\0')])
        with self.assertRaises(ValueError):
            subject.dynsym_name(data, 5)
        data = elf([('.dynsym', 11, dynsym(99)),
                    ('.dynstr', 3, b'\0memcpy\0')])
        with self.assertRaises(ValueError):
            subject.dynsym_name(data, 0)
        data = elf([('.dynsym', 11, dynsym(1)),
                    ('.dynstr', 3, b'\0memcpy')])
        with self.assertRaises(ValueError):
            subject.dynsym_name(data, 0)

    def test_wrong_type_dynsym_dynstr_refused(self):
        data = elf([('.dynsym', 8, dynsym(1)),
                    ('.dynstr', 3, b'\0memcpy\0')])
        with self.assertRaisesRegex(ValueError, 'SHT_DYNSYM'):
            subject.dynsym_name(data, 0)
        data = elf([('.dynsym', 11, dynsym(1)),
                    ('.dynstr', 1, b'\0memcpy\0')])
        with self.assertRaisesRegex(ValueError, 'SHT_STRTAB'):
            subject.dynsym_name(data, 0)


if __name__ == '__main__':
    unittest.main()
