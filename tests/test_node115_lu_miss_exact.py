"""Exact-shape controls for read_va() in tools/node115_lu_miss.py.

read_va() maps addresses through the ELF section table, so the test points
the verifier's BIN global at a synthetic image instead of node #115.
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_node115_lu_miss_identity import ins, synthetic_elf


class ReadVaExactTests(unittest.TestCase):
    def test_read_va_exact_va_n_bounds(self):
        # .text is VA 0x2000..0x2100 at file offset 0x1000.
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp).resolve() / 'image'
            image.write_bytes(synthetic_elf())
            with mock.patch.object(ins, 'BIN', image):
                self.check_read_va(ins.read_va)

    def check_read_va(self, read_va):
        # n<0 read to EOF and n==0 returned empty before the fix;
        # bool n aliased 1.
        for va, n in [(0x2000, 0), (0x2000, -1), (True, 1), (0x2000, True)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    read_va(va, n)
        with self.assertRaisesRegex(ValueError, 'virtual address must be'):
            read_va(0, 2)
        for va in (0x1fff, 0x20ff):
            with self.subTest(va=va):
                with self.assertRaisesRegex(ValueError, 'outside .text'):
                    read_va(va, 2)
        self.assertEqual(read_va(0x2000, 2), b'\xf3\x0f')


if __name__ == '__main__':
    unittest.main()
