"""Regression tests: relocation_records must refuse section tables that
run past the input instead of raising raw struct/Unicode errors."""

import struct
import unittest

from tools import abci_ring_growth115 as growth


def _sec(name, typ, offset, size):
    return {'name': name, 'type': typ, 'flags': 2, 'address': 0x1000,
            'offset': offset, 'size': size}


def _image(rela_off=0, dynsym_off=24, dynstr_off=96, name=b'memcpy'):
    # One RELATIVE relocation for slot 0x2000, one GLOB_DAT for 0x2008
    # naming symbol 1, whose name lives in .dynstr.
    data = bytearray(160)
    struct.pack_into('<QQq', data, 0, 0x2000, 8, 0x3000)
    struct.pack_into('<QQq', data, 24, 0x2008, (1 << 32) | 6, 0)
    struct.pack_into('<I', data, 48 + 24, 1)  # symbol 1 name offset
    data[96:96 + len(name) + 2] = b'\0' + name + b'\0'
    secs = [_sec('.rela.dyn', 4, rela_off, 48),
            _sec('.dynsym', 11, dynsym_off + 24, 48),
            _sec('.dynstr', 3, dynstr_off, 24)]
    slots = [('a', 'new', 0x2000, 8, 0x3000, ''),
             ('b', 'new', 0x2008, 6, None, 'memcpy')]
    return bytes(data), secs, slots


class RelocationBoundsTests(unittest.TestCase):
    def test_valid_table_still_reads(self):
        data, secs, slots = _image()
        rows = growth.relocation_records(data, secs, slots)
        self.assertEqual([row[7] for row in rows], ['', 'memcpy'])

    def test_rela_table_past_input_refused_cleanly(self):
        data, secs, slots = _image(rela_off=1000)
        with self.assertRaises(ValueError):
            growth.relocation_records(data, secs, slots)

    def test_dynsym_table_past_input_refused_cleanly(self):
        data, secs, slots = _image(dynsym_off=1000)
        with self.assertRaises(ValueError):
            growth.relocation_records(data, secs, slots)

    def test_inflated_section_sizes_refused_cleanly(self):
        # A section claiming bytes past the end of the input must be
        # refused even when the wanted rows happen to lie inside it.
        for name in ('.rela.dyn', '.dynsym', '.dynstr'):
            data, secs, slots = _image()
            next(s for s in secs if s['name'] == name)['size'] += 24 * 40
            with self.assertRaises(ValueError, msg=name):
                growth.relocation_records(data, secs, slots)


if __name__ == '__main__':
    unittest.main()
