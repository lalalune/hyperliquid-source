#!/usr/bin/env python3
"""Memory.bytes_at must not read past a mapped section's end (#115).

The file bytes after a section sit at other addresses (or nowhere), so a
crossing read fabricated evidence bytes, and at end of file it silently
returned a short slice. VA-contiguous sections still read across.
"""
import os
import sys
import unittest

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import x86_115 as X  # noqa: E402


def memory(blob, mapped):
    image = object.__new__(X.Image)
    image.blob = blob
    image.mapped = mapped
    return X.Memory(image)


def section(address, size, offset):
    return {"address": address, "size": size, "offset": offset, "type": 1, "name": ".rodata"}


class BytesAtSectionBoundary(unittest.TestCase):
    def test_in_section_read_unchanged(self):
        mem = memory(b"ABCDWXYZ", [section(0x1000, 4, 0)])
        self.assertEqual(mem.bytes_at(0x1000, 4), b"ABCD")
        self.assertEqual(mem.bytes_at(0x1003, 1), b"D")
        self.assertEqual(mem.read(0x1000, 4), int.from_bytes(b"ABCD", "little"))

    def test_crossing_section_end_halts_instead_of_leaking_file_bytes(self):
        mem = memory(b"ABCDWXYZ", [section(0x1000, 4, 0)])
        with self.assertRaises(X.Halt):
            mem.bytes_at(0x1002, 4)          # was b"CDWX"
        with self.assertRaises(X.Halt):
            mem.bytes_at(0x1003, 2)          # was b"DW"
        with self.assertRaises(X.Halt):
            mem.read(0x1002, 8)

    def test_crossing_at_end_of_file_halts_instead_of_short_slice(self):
        mem = memory(b"ABCD", [section(0x1000, 4, 0)])
        with self.assertRaises(X.Halt):
            mem.bytes_at(0x1002, 4)          # was b"CD" (len 2)

    def test_gap_between_sections_halts(self):
        mem = memory(b"ABCDWXYZ", [section(0x1000, 4, 0), section(0x2000, 4, 4)])
        with self.assertRaises(X.Halt):
            mem.bytes_at(0x1002, 4)
        self.assertEqual(mem.bytes_at(0x2000, 4), b"WXYZ")

    def test_va_contiguous_sections_read_across_at_their_own_offsets(self):
        # Second section is VA-adjacent but its file bytes are elsewhere;
        # the bytes between the two file ranges must not appear.
        mem = memory(b"ABCD....WXYZ", [section(0x1000, 4, 0), section(0x1004, 4, 8)])
        self.assertEqual(mem.bytes_at(0x1002, 4), b"CDWX")
        self.assertEqual(mem.bytes_at(0x1000, 8), b"ABCDWXYZ")

    def test_unmapped_start_still_halts(self):
        mem = memory(b"ABCDWXYZ", [section(0x1000, 4, 0)])
        with self.assertRaises(X.Halt):
            mem.bytes_at(0x1004, 2)
        with self.assertRaises(X.Halt):
            mem.bytes_at(0x0FF0, 4)


if __name__ == "__main__":
    unittest.main()
