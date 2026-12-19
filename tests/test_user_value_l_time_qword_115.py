"""read_va/rel_target native qword width in user_value_l_time_115.

Minimal synthetic ELF64: one file-backed section at VA 0x1000.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import user_value_l_time_115 as packet

BASE = 0x1000


def elf():
    names = b'\x00.text\x00.shstrtab\x00'
    data = bytearray(0x400)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<Q', data, 40, 64)        # e_shoff
    struct.pack_into('<HHH', data, 58, 64, 3, 2)
    struct.pack_into('<IIQQQQIIQQ', data, 128,
                     1, 1, 6, BASE, 0x200, 0x100, 0, 0, 16, 0)
    struct.pack_into('<IIQQQQIIQQ', data, 192,
                     7, 3, 0, 0, 0x300, len(names), 0, 0, 1, 0)
    data[0x200:0x210] = b'ABCDEFGHIJKLMNOP'
    struct.pack_into('<i', data, 0x220, 0x10)   # rel32 at BASE+0x20
    data[0x300:0x300 + len(names)] = names
    return bytes(data)


class ReadVaQwordTests(unittest.TestCase):
    def setUp(self):
        self.data = elf()

    def test_normal_read(self):
        self.assertEqual(packet.read_va(self.data, BASE, 4), b'ABCD')

    def test_va_spellings_wrap_at_qword_width(self):
        for va in (BASE + (1 << 64), BASE - (1 << 64), BASE + (2 << 64)):
            self.assertEqual(packet.read_va(self.data, va, 4), b'ABCD')

    def test_negative_size_refused(self):
        with self.assertRaises(ValueError):
            packet.read_va(self.data, BASE + 4, -4)

    def test_bool_and_subclass_refused(self):
        class V(int):
            pass
        for va, size in ((True, 4), (BASE, True), (V(BASE), 4), (BASE, V(4))):
            with self.assertRaises(ValueError):
                packet.read_va(self.data, va, size)
        with self.assertRaises(ValueError):
            packet.read_va(bytearray(self.data), BASE, 4)

    def test_rel_target_wraps_and_refuses_bool(self):
        want = BASE + 0x1f + 5 + 0x10
        self.assertEqual(packet.rel_target(self.data, BASE + 0x1f, 5), want)
        self.assertEqual(
            packet.rel_target(self.data, BASE + 0x1f + (1 << 64), 5), want)
        with self.assertRaises(ValueError):
            packet.rel_target(self.data, BASE + 0x1f, True)


if __name__ == '__main__':
    unittest.main()
