import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_storage_account_extcodecopy115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class ShiftD3FlagsTests(unittest.TestCase):
    def step_code(self, code, rax=0, rcx=0, init_flags=(False, False, False, False)):
        m = target.Machine.__new__(target.Machine)
        m.image = FakeImage(code)
        m.cache = {}
        m.override = {}
        m.seen = set()
        m.regs = [0] * 16
        m.xmm = [0] * 16
        m.regions = []
        m.stubs = {}
        m.words = {}
        m.steps = 0
        m.writes = 0
        m.stops = set()
        m.calls = []
        m.regs[0] = rax
        m.regs[1] = rcx
        m.cf, m.of, m.zf, m.sf = init_flags
        m.pf = False
        m.step(m.image.base)
        return m

    def test_d3_cl_shifts_set_cf_and_1bit_of(self):
        for a in (0, 1, 0x4000_0000_0000_0000, 0x8000_0000_0000_0001, 0xC000_0000_0000_0000):
            for count in (1, 2, 7, 63):
                # 48 D3 E0 = shl rax, cl
                m = self.step_code(b"\x48\xd3\xe0", rax=a, rcx=count)
                res_l = (a << count) & ((1 << 64) - 1)
                cf_l = bool((a >> (64 - count)) & 1)
                self.assertEqual(m.regs[0], res_l)
                self.assertIs(m.cf, cf_l)
                self.assertIs(m.of, (bool(res_l >> 63) != cf_l) if count == 1 else None)

                # 48 D3 E8 = shr rax, cl
                m = self.step_code(b"\x48\xd3\xe8", rax=a, rcx=count)
                res_r = a >> count
                cf_r = bool((a >> (count - 1)) & 1)
                self.assertEqual(m.regs[0], res_r)
                self.assertIs(m.cf, cf_r)
                self.assertIs(m.of, bool(a >> 63) if count == 1 else None)
                # 48 D3 F8 = sar rax, cl
                m = self.step_code(b"\x48\xd3\xf8", rax=a, rcx=count)
                signed_a = a - (1 << 64) if a >> 63 else a
                res_s = (signed_a >> count) & ((1 << 64) - 1)
                cf_s = bool((a >> (count - 1)) & 1)
                self.assertEqual(m.regs[0], res_s)
                self.assertIs(m.cf, cf_s)
                self.assertIs(m.of, False if count == 1 else None)

    def test_d3_count_zero_preserves_flags(self):
        for cl in (0, 64):
            m = self.step_code(b"\x48\xd3\xe0", rax=0x8000_0000_0000_0001, rcx=cl, init_flags=(True, True, True, True))
            self.assertEqual(m.regs[0], 0x8000_0000_0000_0001)
            self.assertEqual((m.cf, m.of, m.zf, m.sf), (True, True, True, True))

    def test_d3_16bit_count_over_width_sets_cf_false(self):
        # 66 D3 E0 = shl ax, cl with cl=17 (> 16)
        m = self.step_code(b"\x66\xd3\xe0", rax=0xFFFF, rcx=17)
        self.assertEqual(m.regs[0] & 0xFFFF, 0)
        self.assertIs(m.cf, False)


if __name__ == "__main__":
    unittest.main()
