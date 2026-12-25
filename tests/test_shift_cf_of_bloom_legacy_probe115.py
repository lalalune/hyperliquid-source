import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bloom_legacy_probe115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class BloomShiftFlagsTests(unittest.TestCase):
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
        m.step(m.image.base)
        return m

    def test_shl_and_shr_cl_set_cf_and_1bit_of(self):
        for a in (0, 1, 0x4000_0000_0000_0000, 0x8000_0000_0000_0001, 0xC000_0000_0000_0000):
            for count in (1, 2, 7, 63):
                m = self.step_code(b"\x48\xd3\xe0", rax=a, rcx=count)
                res_l = (a << count) & ((1 << 64) - 1)
                cf_l = bool((a >> (64 - count)) & 1)
                self.assertEqual(m.regs[0], res_l)
                self.assertIs(m.cf, cf_l)
                self.assertIs(m.of, (bool(res_l >> 63) != cf_l) if count == 1 else None)

                m = self.step_code(b"\x48\xd3\xe8", rax=a, rcx=count)
                res_r = a >> count
                cf_r = bool((a >> (count - 1)) & 1)
                self.assertEqual(m.regs[0], res_r)
                self.assertIs(m.cf, cf_r)
                self.assertIs(m.of, bool(a >> 63) if count == 1 else None)

    def test_zero_count_preserves_flags(self):
        for code in (b"\x48\xd3\xe0", b"\x48\xd3\xe8"):
            m = self.step_code(code, rax=0x8000_0000_0000_0001, rcx=64, init_flags=(True, True, True, False))
            self.assertEqual((m.cf, m.of, m.zf, m.sf), (True, True, True, False))


if __name__ == "__main__":
    unittest.main()
