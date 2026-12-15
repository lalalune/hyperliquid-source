import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from error_vtable import reference_census, relocations


def elf(sections):
    """Minimal ELF64-LE image.

    sections: [(name, type, payload, link, entsize)] plus .shstrtab.
    Section index i in the list is ELF index i+1 (0 is the null header).
    """
    names = b'\0'
    offsets = {}
    for name, _typ, _payload, _link, _entsize in sections:
        if name not in offsets:
            offsets[name] = len(names)
            names += name.encode() + b'\0'
    shstr_name = len(names)
    names += b'.shstrtab\0'
    body = bytearray(b'\x7fELF\x02\x01' + b'\0' * 58)
    rows = [(0, 0, 0, 0, 0, 0, 0)]
    for name, typ, payload, link, entsize in sections:
        off = len(body)
        body += payload
        rows.append((offsets[name], typ, 0x1000 + off, off,
                     len(payload), link, entsize))
    shstr_off = len(body)
    body += names
    rows.append((shstr_name, 3, 0, shstr_off, len(names), 0, 0))
    shoff = len(body)
    for name_off, typ, addr, off, size, link, entsize in rows:
        body += struct.pack('<IIQQQQIIQQ', name_off, typ, 0, addr, off,
                            size, link, 0, 1, entsize)
    struct.pack_into('<Q', body, 40, shoff)
    struct.pack_into('<HHH', body, 58, 64, len(rows), len(rows) - 1)
    return bytes(body)


def rela(*entries):
    return b''.join(struct.pack('<QQq', off, info, addend)
                    for off, info, addend in entries)


def sym(name_off):
    return struct.pack('<IBBHQQ', name_off, 0, 0, 0, 0, 0)


# .rela.dyn (index 1) -> .dynsym (2) -> .dynstr (3)
DYNSYM = sym(0) + sym(1) + sym(5)          # foo, bar
DYNSTR = b'\0foo\0bar\0'


def rela_elf(payload, entsize=24, link=2, dynsym=DYNSYM):
    return elf([('.rela.dyn', 4, payload, link, entsize),
                ('.dynsym', 11, dynsym, 3, 24),
                ('.dynstr', 3, DYNSTR, 0, 0)])


class ErrorVtableRelaExactTest(unittest.TestCase):
    def test_valid_table_is_read(self):
        data = rela_elf(rela((0x2000, 8, 0x3000),
                             (0x2008, (1 << 32) | 6, 0),
                             (0x2010, (2 << 32) | 7, 0),
                             (0x2018, 1, 0)))
        rel = relocations(data)
        self.assertEqual(rel['map'], {
            0x2000: {'type': 8, 'addend': 0x3000, 'symbol': None},
            0x2008: {'type': 6, 'addend': 0, 'symbol': 'foo'},
            0x2010: {'type': 7, 'addend': 0, 'symbol': 'bar'},
            0x2018: {'type': 1, 'addend': 0, 'symbol': None},
        })
        self.assertEqual(rel['counts'], {'relative': 1, 'glob_dat': 1,
                                         'jump_slot': 1, 'total': 4})

    def test_duplicate_relocation_slot_is_refused(self):
        # The map is keyed by slot, so a second record at the same
        # slot silently replaced the target the census pins.
        data = rela_elf(rela((0x2000, 8, 0x3000),
                             (0x2000, 8, 0x4000)))
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            relocations(data)

    def test_truncated_rela_record_is_refused(self):
        # size // entsize dropped the trailing partial record.
        data = rela_elf(rela((0x2000, 8, 0x3000)) + b'\x01')
        with self.assertRaises(ValueError):
            relocations(data)

    def test_zero_entsize_rela_is_refused(self):
        # `not s['entsize']` silently skipped the whole table, so
        # the census pinned slots from an empty relocation map.
        data = rela_elf(rela((0x2000, 8, 0x3000)), entsize=0)
        with self.assertRaises(ValueError):
            relocations(data)

    def test_wrong_entsize_rela_is_refused(self):
        data = rela_elf(rela((0x2000, 8, 0x3000)), entsize=16)
        with self.assertRaises(ValueError):
            relocations(data)

    def test_rela_link_out_of_range_is_a_value_error(self):
        data = rela_elf(rela((0x2000, 8, 0x3000)), link=99)
        with self.assertRaises(ValueError):
            relocations(data)

    def test_symbol_index_out_of_range_is_a_value_error(self):
        data = rela_elf(rela((0x2008, (99 << 32) | 6, 0)))
        with self.assertRaises(ValueError):
            relocations(data)

    def test_truncated_section_header_table_is_a_value_error(self):
        data = bytearray(rela_elf(rela((0x2000, 8, 0x3000))))
        struct.pack_into('<Q', data, 40, len(data) - 10)
        with self.assertRaises(ValueError):
            relocations(bytes(data))

    def test_duplicate_text_section_is_refused(self):
        # reference_census() took the first .text, so a duplicate
        # silently decided which range the census scans and could
        # hide a second reference to the vtable.
        data = elf([('.text', 1, b'\x90' * 16, 0, 0),
                    ('.text', 1, b'\x90' * 16, 0, 0)])
        with self.assertRaisesRegex(ValueError, r'exactly one \.text'):
            reference_census(data, {'map': {}}, {})

    def test_missing_text_is_a_value_error(self):
        data = elf([('.rela.dyn', 4, b'', 0, 24)])
        with self.assertRaisesRegex(ValueError, r'exactly one \.text'):
            reference_census(data, {'map': {}}, {})

    def test_nobits_text_is_refused(self):
        # SHT_NOBITS occupies no file bytes; scanning its offset
        # fabricates reference sites from unrelated bytes.
        data = elf([('.text', 8, b'\x90' * 16, 0, 0)])
        with self.assertRaisesRegex(ValueError, 'NOBITS'):
            reference_census(data, {'map': {}}, {})


if __name__ == '__main__':
    unittest.main()
