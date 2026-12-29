import unittest
import hip3_subrecord_helpers_115 as m


class _BufImg:
    def __init__(self, data):
        self.data = data.ljust(16, bytes([0x90]))
        self.cache = dict()

    def read(self, va, n):
        # A negative, bool/float, or over-long length must not be
        # silently served a truncated (or near-full) slice: that
        # masks a decoder asking for bytes the image does not hold.
        if type(n) is not int or not 0 <= n <= len(self.data):
            raise ValueError(f"read length {n!r} outside image")
        return self.data[:n]


class TestRexWOver66Priority(unittest.TestCase):
    def test_66_48_c7_reads_4byte_sign_extended_imm(self):
        # 66 48 c7 c0 78 56 34 12 -> mov rax, 0x12345678 (REX.W overrides 0x66)
        ins = m.decode(_BufImg(bytes.fromhex("66 48 c7 c0 78 56 34 12")), 0x1000)
        self.assertEqual(ins.size, 8)
        self.assertEqual(ins.length, 8)
        self.assertEqual(ins.imm, 0x12345678)

    def test_66_c7_without_rexw_still_reads_2byte_imm(self):
        # 66 c7 c0 34 12 -> mov ax, 0x1234
        ins = m.decode(_BufImg(bytes.fromhex("66 c7 c0 34 12")), 0x1000)
        self.assertEqual(ins.size, 2)
        self.assertEqual(ins.length, 5)
        self.assertEqual(ins.imm, 0x1234)

    def test_66_81_reads_2byte_imm(self):
        # 66 81 c0 34 12 -> add ax, 0x1234 (16-bit immediate without REX.W)
        ins = m.decode(_BufImg(bytes.fromhex("66 81 c0 34 12")), 0x1000)
        self.assertEqual(ins.op, "add")
        self.assertEqual(ins.size, 2)
        self.assertEqual(ins.length, 5)
        self.assertEqual(ins.imm, 0x1234)

    def test_66_48_81_reads_4byte_sign_extended_imm(self):
        # 66 48 81 c0 78 56 34 12 -> add rax, 0x12345678 (REX.W overrides 0x66)
        ins = m.decode(_BufImg(bytes.fromhex("66 48 81 c0 78 56 34 12")), 0x1000)
        self.assertEqual(ins.op, "add")
        self.assertEqual(ins.size, 8)
        self.assertEqual(ins.length, 8)
        self.assertEqual(ins.imm, 0x12345678)


if __name__ == "__main__":
    unittest.main()
