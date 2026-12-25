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


class Shift0xC10xD1FlagsTests(unittest.TestCase):
    def make_machine(self, code, rax=0):
        cls = getattr(target, "Machine", None) or getattr(target, "Patched")
        m = cls.__new__(cls)
        m.image = FakeImage(code)
        m.cache = {}
        m.icache = {}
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
        m.cf = True
        m.of = True
        m.zf = True
        m.sf = True
        m.pf = True
        return m

    def test_zero_count_shift_preserves_flags(self):
        # 48 C1 E0 00 = shl rax, 0 -> flags unchanged
        m = self.make_machine(b"\x48\xc1\xe0\x00", rax=5)
        m.step(m.image.base)
        self.assertEqual(m.regs[0], 5)
        self.assertIs(m.cf, True)
        self.assertIs(m.of, True)
        self.assertIs(m.zf, True)
        self.assertIs(m.sf, True)

    def test_shl_and_shr_set_cf_and_1bit_of(self):
        # 48 D1 E0 = shl rax, 1 on 0x8000_0000_0000_0000 -> res=0, CF=1, OF=1
        m = self.make_machine(b"\x48\xd1\xe0", rax=1 << 63)
        m.step(m.image.base)
        self.assertEqual(m.regs[0], 0)
        self.assertIs(m.cf, True)
        self.assertIs(m.of, True)

        # 48 D1 E8 = shr rax, 1 on 0x8000_0000_0000_0001 -> CF=1, OF=1 (orig MSB)
        m2 = self.make_machine(b"\x48\xd1\xe8", rax=(1 << 63) | 1)
        m2.step(m2.image.base)
        self.assertIs(m2.cf, True)
        self.assertIs(m2.of, True)

        # 48 C1 E0 02 = shl rax, 2 -> OF undefined (None)
        m3 = self.make_machine(b"\x48\xc1\xe0\x02", rax=1 << 62)
        m3.step(m3.image.base)
        self.assertIs(m3.cf, True)
        self.assertIsNone(m3.of)

    def test_rol_updates_cf_and_1bit_of_and_wraps_count(self):
        # 48 D1 C0 = rol rax, 1 on 0x8000_0000_0000_0000 -> res=1, CF=1, OF=1
        m = self.make_machine(b"\x48\xd1\xc0", rax=1 << 63)
        m.step(m.image.base)
        self.assertEqual(m.regs[0], 1)
        self.assertIs(m.cf, True)
        self.assertIs(m.of, True)

        # 66 C1 C0 10 = rol ax, 16 (count=16 wraps mod 16 -> rot=0, res unchanged, CF=LSB=1, OF=None)
        m2 = self.make_machine(b"\x66\xc1\xc0\x10", rax=0x0001)
        m2.cf = False
        m2.of = True
        m2.step(m2.image.base)
        self.assertEqual(m2.regs[0] & 0xFFFF, 1)
        self.assertIs(m2.cf, True)
        self.assertIsNone(m2.of)

    def test_sar_sets_cf_and_clears_1bit_of(self):
        # 48 D1 F8 = sar rax, 1 on -1 (odd negative -> CF=1, OF=0)
        m = self.make_machine(b"\x48\xd1\xf8", rax=(1 << 64) - 1)
        m.of = True
        m.step(m.image.base)
        self.assertEqual(m.regs[0], (1 << 64) - 1)
        self.assertIs(m.cf, True)
        self.assertIs(m.of, False)


if __name__ == "__main__":
    unittest.main()
