import unittest
import re010_action_msgpack_number_identifier_115 as m


class _BufImg:
    """Code blob mapped at BASE; reads outside it fail the test loudly.

    The previous double ignored `va` entirely and returned the blob
    prefix for any address, so a decoder reading at the wrong address
    (or past the end, getting a silently short read) still passed.
    """

    BASE = 0x1000

    def __init__(self, data):
        self.data = data.ljust(16, bytes([0x90]))

    def read(self, va, n):
        offset = va - self.BASE
        if offset < 0 or n < 0 or offset + n > len(self.data):
            raise AssertionError(
                f"read outside image: va={va:#x} n={n} "
                f"image=[{self.BASE:#x}, {self.BASE + len(self.data):#x})")
        return self.data[offset:offset + n]


class TestGroup11C6C7RegExt(unittest.TestCase):
    def test_c7_ext0_decodes_mov(self):
        ins = m.decode(_BufImg(bytes.fromhex("c7 c0 78 56 34 12")), 0x1000)
        self.assertEqual(ins.op, "mov")
        self.assertEqual(ins.a, ("r", 0))
        self.assertEqual(ins.b, ("i", 0x12345678))

    def test_c7_rex_r_with_ext0_still_decodes_mov(self):
        ins = m.decode(_BufImg(bytes.fromhex("44 c7 c0 01 00 00 00")), 0x1000)
        self.assertEqual(ins.op, "mov")
        self.assertEqual(ins.a, ("r", 0))
        self.assertEqual(ins.b, ("i", 1))

    def test_c7_nonzero_ext_raises_fault(self):
        for modrm in (0xc8, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0, 0xf8):
            with self.assertRaises(m.Fault):
                m.decode(_BufImg(bytes([0xc7, modrm, 0x78, 0x56, 0x34, 0x12])), 0x1000)

    def test_c6_ext0_decodes_mov8(self):
        ins = m.decode(_BufImg(bytes.fromhex("c6 c0 2a")), 0x1000)
        self.assertEqual(ins.op, "mov")
        self.assertEqual(ins.w, 8)
        self.assertEqual(ins.a, ("r", 0))
        self.assertEqual(ins.b, ("i", 0x2a))

    def test_c6_nonzero_ext_raises_fault(self):
        for modrm in (0xc8, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0, 0xf8):
            with self.assertRaises(m.Fault):
                m.decode(_BufImg(bytes([0xc6, modrm, 0x2a])), 0x1000)


if __name__ == "__main__":
    unittest.main()
