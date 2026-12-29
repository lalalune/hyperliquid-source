import unittest
import re010_action_type_matcher_115 as m


class _BufImg:
    def __init__(self, data):
        self.data = data.ljust(16, bytes([0x90]))

    def read(self, va, n):
        # A negative, bool/float, or over-long length must not be
        # silently served a truncated (or near-full) slice: that
        # masks a decoder asking for bytes the image does not hold.
        if type(n) is not int or not 0 <= n <= len(self.data):
            raise ValueError(f"read length {n!r} outside image")
        return self.data[:n]


class TestGroup11C7RegExt(unittest.TestCase):
    def test_c7_ext0_decodes_mov(self):
        ins = m.decode(_BufImg(bytes.fromhex("c7 c0 78 56 34 12")), 0x1000)
        self.assertEqual(ins.op, "mov")
        self.assertEqual(ins.b, ("i", 0x12345678))

    def test_c7_nonzero_ext_raises_fault(self):
        for modrm in (0xc8, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0, 0xf8):
            with self.assertRaises(m.Fault):
                m.decode(_BufImg(bytes([0xc7, modrm, 0x78, 0x56, 0x34, 0x12])), 0x1000)


if __name__ == "__main__":
    unittest.main()
