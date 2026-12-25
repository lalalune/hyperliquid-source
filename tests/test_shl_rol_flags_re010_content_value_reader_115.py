import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_content_value_reader_115 as target  # noqa: E402

_MachineCls = getattr(target, "Machine", None) or target.World


class FakeImg:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class Re010ShlRolFlagsTests(unittest.TestCase):
    def step_code(self, code, rax=0, flags=None):
        img = FakeImg(code)
        ins = target.decode(img, img.base)
        m = _MachineCls.__new__(_MachineCls)
        m.r = [0] * 16
        m.r[0] = rax
        m.flags = dict(flags or {"z": 0, "s": 0, "c": 0, "o": 0, "p": 0})
        m.step(ins, img.base + ins.size)
        return m

    def test_shl_sets_cf_1bit_of_and_masks_count(self):
        m = self.step_code(b"\x48\xc1\xe0\x01", rax=0x8000_0000_0000_0001)
        self.assertEqual(m.r[0], 2)
        self.assertEqual(m.flags["c"], 1)
        self.assertEqual(m.flags["o"], 1)

        m2 = self.step_code(b"\x48\xc1\xe0\x02", rax=0x4000_0000_0000_0000)
        self.assertEqual(m2.r[0], 0)
        self.assertEqual(m2.flags["c"], 1)
        self.assertIsNone(m2.flags["o"])

        init = {"z": 1, "s": 1, "c": 1, "o": 1, "p": 1}
        m3 = self.step_code(b"\x48\xc1\xe0\x40", rax=0x1234, flags=init)
        self.assertEqual(m3.r[0], 0x1234)
        self.assertEqual(m3.flags, init)

    def test_rol_sets_cf_1bit_of_and_preserves_flags_on_zero_count(self):
        m = self.step_code(b"\x48\xc1\xc0\x01", rax=0x8000_0000_0000_0000)
        self.assertEqual(m.r[0], 1)
        self.assertEqual(m.flags["c"], 1)
        self.assertEqual(m.flags["o"], 1)

        init = {"z": 1, "s": 0, "c": 1, "o": 1, "p": 0}
        m2 = self.step_code(b"\x48\xc1\xc0\x40", rax=0x1234, flags=init)
        self.assertEqual(m2.r[0], 0x1234)
        self.assertEqual(m2.flags, init)


if __name__ == "__main__":
    unittest.main()
