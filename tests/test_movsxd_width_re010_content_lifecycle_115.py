import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_content_lifecycle_115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class MovsxdWidthTests(unittest.TestCase):
    def make_world(self, code, rax, rcx):
        m = target.World.__new__(target.World)
        m.img = FakeImage(code)
        m.r = [0] * 16
        m.xmm = [0] * 16
        m.mem = {}
        m.stubs = {}
        m.cf = m.zf = m.sf = m.of = m.pf = False
        m.cache = {}
        m.r[0] = rax
        m.r[1] = rcx
        m.rip = m.img.base
        return m

    def test_movsxd_without_rex_w_respects_operand_width(self):
        m32 = self.make_world(b"\x63\xc1", 0x1122_3344_5566_7788, 0xDEAD_BEEF_8000_0001)
        ins32 = target.decode(m32.img, m32.img.base)
        m32.step(ins32, m32.img.base + ins32.size)
        self.assertEqual(m32.r[0], 0x0000_0000_8000_0001)

        m16 = self.make_world(b"\x66\x63\xc1", 0x1122_3344_5566_7788, 0xDEAD_BEEF_8000_0001)
        ins16 = target.decode(m16.img, m16.img.base)
        m16.step(ins16, m16.img.base + ins16.size)
        self.assertEqual(m16.r[0], 0x1122_3344_5566_0001)

        m64 = self.make_world(b"\x48\x63\xc1", 0x1122_3344_5566_7788, 0x0000_0000_8000_0001)
        ins64 = target.decode(m64.img, m64.img.base)
        m64.step(ins64, m64.img.base + ins64.size)
        self.assertEqual(m64.r[0], 0xFFFF_FFFF_8000_0001)


if __name__ == "__main__":
    unittest.main()
