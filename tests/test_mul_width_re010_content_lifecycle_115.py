import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_content_lifecycle_115 as target  # noqa: E402


class MulWidthTests(unittest.TestCase):
    def mul(self, code, rax, rdx, rcx):
        class Img:
            def read(self, va, n):
                return (code + b"\x90" * 16)[va - 0x1000:va - 0x1000 + n]
        w = target.World.__new__(target.World)
        w.r = [0] * 16
        w.r[0], w.r[1], w.r[2] = rax, rcx, rdx
        w.flags = dict(z=0, c=0, s=0, o=0, p=0)
        ins = target.decode(Img(), 0x1000)
        w.step(ins, 0x1000 + ins.size)
        return w.r[0], w.r[2], w.flags["c"], w.flags["o"]

    def test_32_bit_mul_uses_edx_eax(self):
        self.assertEqual(self.mul(b"\xf7\xe1", 0xffffffff80000001, 0x1111111122222222, 0x3333333300000010),
                         (0x10, 0x8, 1, 1))
        self.assertEqual(self.mul(b"\xf7\xe1", 0xffffffff00000003, 0x1111111122222222, 0x3333333300000010),
                         (0x30, 0, 0, 0))

    def test_16_bit_mul_merges_dx_ax(self):
        self.assertEqual(self.mul(b"\x66\xf7\xe1", 0xaaaaaaaaaaaa8001, 0xbbbbbbbbbbbb2222, 0x10),
                         (0xaaaaaaaaaaaa0010, 0xbbbbbbbbbbbb0008, 1, 1))

    def test_64_bit_mul_is_unchanged(self):
        p = 0xffffffff80000001 * 0x3333333300000010
        self.assertEqual(self.mul(b"\x48\xf7\xe1", 0xffffffff80000001, 0, 0x3333333300000010),
                         (p & ((1 << 64) - 1), p >> 64, 1, 1))


if __name__ == "__main__":
    unittest.main()
