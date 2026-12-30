import unittest
import re010_variant_payload_dispatch_115 as m


class _BufImg:
    def __init__(self, data):
        self.data = data.ljust(16, b"\x90")

    def read(self, va, n):
        return self.data[:n]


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



    def test_rm_field_selects_destination(self):
        ins = m.decode(_BufImg(bytes.fromhex("c7 c1 78 56 34 12")), 0x1000)
        self.assertEqual((ins.op, ins.a, ins.b), ("mov", ("r", 1), ("i", 0x12345678)))
        ins = m.decode(_BufImg(bytes.fromhex("c6 c2 2a")), 0x1000)
        self.assertEqual((ins.op, ins.w, ins.a, ins.b), ("mov", 8, ("r", 2), ("i", 0x2a)))

    def test_nonzero_ext_with_nonzero_rm_raises_fault(self):
        for raw in ("c7 c9 78 56 34 12", "c6 d1 2a"):
            with self.assertRaises(m.Fault):
                m.decode(_BufImg(bytes.fromhex(raw)), 0x1000)


if __name__ == "__main__":
    unittest.main()
