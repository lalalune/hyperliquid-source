import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_storage_warm115  # noqa: E402
import re11_warm_table115  # noqa: E402

MODS = (re11_storage_warm115, re11_warm_table115,)


class _DummyImage:
    def __init__(self, code):
        self.buf = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        return self.buf[va - 0x1000:va - 0x1000 + n]

    def code(self, va, n):
        return self.read(va, n)


class TestD3ShiftFlags(unittest.TestCase):
    def test_shl_shr_cl_sets_cf_and_of(self):
        for mod in MODS:
            # 48 D3 E0 = shl rax, cl; 48 D3 E8 = shr rax, cl
            m = mod.Machine(_DummyImage(b"\x48\xd3\xe0\x48\xd3\xe8"))
            # shl 0x8000...0001 by cl=1 -> res=2, CF=1 (shifted-out MSB), OF=1 (MSB(res)^CF = 0^1 = 1)
            m.regs[0] = 0x8000000000000001
            m.regs[1] = 1
            m.cf = False
            m.of = False
            nxt = m.step(0x1000)
            self.assertEqual(m.regs[0], 2, mod.__name__)
            self.assertTrue(m.cf, mod.__name__)
            self.assertTrue(m.of, mod.__name__)

            # shr 0x8000...0001 by cl=1 -> res=0x4000...0000, CF=1 (shifted-out LSB), OF=1 (orig MSB)
            m.regs[0] = 0x8000000000000001
            m.regs[1] = 1
            m.cf = False
            m.of = False
            m.step(nxt)
            self.assertEqual(m.regs[0], 0x4000000000000000, mod.__name__)
            self.assertTrue(m.cf, mod.__name__)
            self.assertTrue(m.of, mod.__name__)

            # count == 0 leaves CF/OF unchanged
            m2 = mod.Machine(_DummyImage(b"\x48\xd3\xe0"))
            m2.regs[0] = 0x8000000000000001
            m2.regs[1] = 0
            m2.cf = True
            m2.of = True
            m2.step(0x1000)
            self.assertTrue(m2.cf, mod.__name__)
            self.assertTrue(m2.of, mod.__name__)


if __name__ == "__main__":
    unittest.main()
