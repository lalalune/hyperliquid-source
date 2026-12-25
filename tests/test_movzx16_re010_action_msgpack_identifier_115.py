import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_msgpack_identifier_115 as target  # noqa: E402

_MachineCls = getattr(target, "Machine", None) or target.World


class FakeImg:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class Re010Movzx16BitTests(unittest.TestCase):
    def step_code(self, code, rax=0x1122334455667788, rcx=0):
        img = FakeImg(code)
        ins = target.decode(img, img.base)
        m = _MachineCls.__new__(_MachineCls)
        m.r = [0] * 16
        m.r[0] = rax
        m.r[1] = rcx
        m.flags = {"z": 0, "s": 0, "c": 0, "o": 0, "p": 0}
        m.step(ins, img.base + ins.size)
        return m

    def test_movzx_16bit_preserves_upper_48_bits(self):
        # 66 0F B6 C1 = movzx ax, cl
        m = self.step_code(b"\x66\x0f\xb6\xc1", rax=0x1122334455667788, rcx=0xDEADBEEF000000AB)
        self.assertEqual(m.r[0], 0x11223344556600AB)

        # 66 0F B7 C1 = movzx ax, cx
        m = self.step_code(b"\x66\x0f\xb7\xc1", rax=0x1122334455667788, rcx=0xDEADBEEF0000BEEF)
        self.assertEqual(m.r[0], 0x112233445566BEEF)

    def test_movzx_32bit_and_64bit_zero_extend(self):
        # 0F B6 C1 = movzx eax, cl
        m = self.step_code(b"\x0f\xb6\xc1", rax=0x1122334455667788, rcx=0xAB)
        self.assertEqual(m.r[0], 0x00000000000000AB)

        # 0F B7 C1 = movzx eax, cx
        m = self.step_code(b"\x0f\xb7\xc1", rax=0x1122334455667788, rcx=0xCAFE)
        self.assertEqual(m.r[0], 0x000000000000CAFE)

        # 48 0F B6 C1 = movzx rax, cl
        m = self.step_code(b"\x48\x0f\xb6\xc1", rax=0x1122334455667788, rcx=0x7F)
        self.assertEqual(m.r[0], 0x000000000000007F)

        # 66 48 0F B7 C1 = movzx rax, cx (REX.W overrides 0x66)
        m = self.step_code(b"\x66\x48\x0f\xb7\xc1", rax=0x1122334455667788, rcx=0xBEEF)
        self.assertEqual(m.r[0], 0x000000000000BEEF)


if __name__ == "__main__":
    unittest.main()
