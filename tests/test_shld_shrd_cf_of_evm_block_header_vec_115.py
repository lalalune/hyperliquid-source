import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_block_header_vec_115 as target  # noqa: E402

_MachineCls = getattr(target, "Machine", None) or target.XMachine


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class ShldShrdFlagsTests(unittest.TestCase):
    def step_code(self, code, rax=0, rdx=0, rcx=0, init_flags=(False, False, False, False)):
        m = _MachineCls.__new__(_MachineCls)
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
        m.regs[2] = rdx
        m.cf, m.of, m.zf, m.sf = init_flags
        m.pf = False
        m.step(m.image.base)
        return m

    def test_shld_cl_cf_and_of(self):
        vals = (0, 1, 0x7FFF_FFFF_FFFF_FFFF, 0x8000_0000_0000_0000, 0xC000_0000_0000_0001, 0xA5A5_A5A5_5A5A_5A5A)
        for a in vals:
            for b in (0, 1, 0x8000_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF):
                for count in (1, 2, 7, 31):  # 32+ masks to count & 31 (see count-mask regression)
                    with self.subTest(a=hex(a), b=hex(b), count=count):
                        # 48 0F A5 D0 = shld rax, rdx, cl
                        m = self.step_code(b"\x48\x0f\xa5\xd0", rax=a, rdx=b, rcx=count)
                        res = ((a << count) | (b >> (64 - count))) & ((1 << 64) - 1)
                        self.assertEqual(m.regs[0], res)
                        self.assertIs(m.cf, bool((a >> (64 - count)) & 1))
                        expected_of = bool(((a ^ res) >> 63) & 1) if count == 1 else None
                        self.assertIs(m.of, expected_of)
        for count in (0, 32, 64):
            m = self.step_code(b"\x48\x0f\xa5\xd0", rax=0x8000_0000_0000_0000, rdx=1, rcx=count, init_flags=(True, True, True, False))
            self.assertEqual((m.cf, m.of, m.zf, m.sf), (True, True, True, False))
    def test_shld_imm_and_shrd_cf_and_of(self):
        vals = (0, 1, 0x7FFF_FFFF_FFFF_FFFF, 0x8000_0000_0000_0000, 0xC000_0000_0000_0001, 0xA5A5_A5A5_5A5A_5A5A)
        for a in vals:
            for b in (0, 1, 0x8000_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF):
                for count in (1, 2, 7, 31):  # 32+ masks to count & 31 (see count-mask regression)
                    with self.subTest(a=hex(a), b=hex(b), count=count):
                        # 48 0F A4 D0 <imm8> = shld rax, rdx, imm8
                        m = self.step_code(b"\x48\x0f\xa4\xd0" + bytes([count]), rax=a, rdx=b)
                        res_l = ((a << count) | (b >> (64 - count))) & ((1 << 64) - 1)
                        self.assertEqual(m.regs[0], res_l)
                        self.assertIs(m.cf, bool((a >> (64 - count)) & 1))
                        self.assertIs(m.of, bool(((a ^ res_l) >> 63) & 1) if count == 1 else None)

                        # 48 0F AC D0 <imm8> = shrd rax, rdx, imm8
                        m = self.step_code(b"\x48\x0f\xac\xd0" + bytes([count]), rax=a, rdx=b)
                        res_r = ((a >> count) | (b << (64 - count))) & ((1 << 64) - 1)
                        self.assertEqual(m.regs[0], res_r)
                        self.assertIs(m.cf, bool((a >> (count - 1)) & 1))
                        self.assertIs(m.of, bool(((a ^ res_r) >> 63) & 1) if count == 1 else None)

                        # 48 0F AD D0 = shrd rax, rdx, cl
                        m = self.step_code(b"\x48\x0f\xad\xd0", rax=a, rdx=b, rcx=count)
                        self.assertEqual(m.regs[0], res_r)
                        self.assertIs(m.cf, bool((a >> (count - 1)) & 1))
                        self.assertIs(m.of, bool(((a ^ res_r) >> 63) & 1) if count == 1 else None)
        for count in (0, 32, 64):
            for code in (b"\x48\x0f\xa4\xd0" + bytes([count]), b"\x48\x0f\xac\xd0" + bytes([count]), b"\x48\x0f\xad\xd0"):
                m = self.step_code(code, rax=0x8000_0000_0000_0001, rdx=1, rcx=count, init_flags=(True, False, True, False))
                self.assertEqual((m.cf, m.of, m.zf, m.sf), (True, False, True, False))


if __name__ == "__main__":
    unittest.main()
