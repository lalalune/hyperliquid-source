import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_msgpack_number_identifier_115 as target  # noqa: E402

_MachineCls = getattr(target, "Machine", None) or target.World


class FakeImg:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class Re010MovsxdWidthTests(unittest.TestCase):
    def step_code(self, code, rax=0xAAAAAAAAAAAAAAAA, rcx=0x1122334480000001):
        img = FakeImg(code)
        ins = target.decode(img, img.base)
        m = _MachineCls.__new__(_MachineCls)
        m.r = [0] * 16
        m.r[0] = rax
        m.r[1] = rcx
        m.flags = {"z": 0, "s": 0, "c": 0, "o": 0, "p": 0}
        m.step(ins, img.base + ins.size)
        return m

    def test_movsxd_honors_rexw_and_non_rexw_widths(self):
        # 48 63 C1 = movsxd rax, ecx -> sign-extend 32->64
        m64 = self.step_code(b"\x48\x63\xc1")
        self.assertEqual(m64.r[0], 0xFFFFFFFF80000001)

        # 63 C1 = movsxd eax, ecx (REX.W=0) -> 32-bit zero-extend to 64
        m32 = self.step_code(b"\x63\xc1")
        self.assertEqual(m32.r[0], 0x0000000080000001)

        # 66 63 C1 = movsxd ax, cx (66, REX.W=0) -> 16-bit write preserving upper 48 bits
        m16 = self.step_code(b"\x66\x63\xc1")
        self.assertEqual(m16.r[0], 0xAAAAAAAAAAAA0001)


if __name__ == "__main__":
    unittest.main()
