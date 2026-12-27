import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_lz4_stream_api_115 as lz4  # noqa: E402
import transport_poll_shells_115 as poll  # noqa: E402


class FakeImg:
    def __init__(self, code):
        self.code = bytes(code).ljust(64, b"\x90")
        self.patches = {}
        self.cache = {}

    def byte(self, va):
        return self.code[va]

    def window(self, va, n=16):
        return self.code[va:va + n]

    def read(self, va, n):
        return self.code[va:va + n]


def run_poll(code, regs):
    m = poll.Machine.__new__(poll.Machine)
    m.image, m.hooks, m.mem, m.cache, m.counts = FakeImg(code + [0xc3]), {}, {}, {}, None
    m.reg, m.xmm, m.flags, m.log = [0] * 16, [0, 0], 0, []
    m.reg[4] = poll.STACK_TOP
    m.push(poll.SENTINEL)
    for i, v in regs.items():
        m.reg[i] = v
    m.run(0)
    return m


def run_lz4(code, regs):
    img = FakeImg(code)
    ins = lz4.decode(img, 0)
    m = lz4.Machine.__new__(lz4.Machine)
    m.img, m.lo, m.hi = img, 0, 64
    m.regs = [0] * 16
    m.flags = {"zf": 0, "sf": 0, "cf": 0, "of": 0, "pf": 0}
    m.writes, m.fills, m.trace = {}, [], []
    m.seed, m.malloc_fail, m.heap = 1, False, 0
    m.steps, m.max_steps = 0, 100
    for i, v in regs.items():
        m.regs[i] = v
    m.step(ins)
    return ins, m


class MovsxdWidthTests(unittest.TestCase):
    def test_plain_movsxd_r32_zero_extends(self):
        # 63 c1 = movsxd eax, ecx: identity at 32 bits, upper half cleared,
        # NOT sign-extended to 64.
        m = run_poll([0x63, 0xc1], {0: 0xAAAAAAAAAAAAAAAA, 1: 0xFFFFFFFF80000000})
        self.assertEqual(m.reg[0], 0x80000000)
        ins, m2 = run_lz4([0x63, 0xc1], {0: 0xAAAAAAAAAAAAAAAA, 1: 0xFFFFFFFF80000000})
        self.assertEqual(ins.bits, 32)
        self.assertEqual(m2.regs[0], 0x80000000)

    def test_movsxd_r16_preserves_upper(self):
        # 66 63 c1 = movsxd ax, cx: only AX written, upper 48 bits kept.
        m = run_poll([0x66, 0x63, 0xc1], {0: 0xAAAAAAAAAAAA0000, 1: 0x1234567880008001})
        self.assertEqual(m.reg[0], 0xAAAAAAAAAAAA8001)
        ins, m2 = run_lz4([0x66, 0x63, 0xc1], {0: 0xAAAAAAAAAAAA0000, 1: 0x1234567880008001})
        self.assertEqual(ins.bits, 16)
        self.assertEqual(m2.regs[0], 0xAAAAAAAAAAAA8001)

    def test_rexw_movsxd_sign_extends_control(self):
        # 48 63 c1 = movsxd rax, ecx: sign-extend 32 -> 64 (unchanged).
        m = run_poll([0x48, 0x63, 0xc1], {1: 0x80000000})
        self.assertEqual(m.reg[0], 0xFFFFFFFF80000000)
        ins, m2 = run_lz4([0x48, 0x63, 0xc1], {1: 0x80000000})
        self.assertEqual(ins.bits, 64)
        self.assertEqual(m2.regs[0], 0xFFFFFFFF80000000)

    def test_rexw_wins_over_66_control(self):
        # 66 48 63 c1 is still movsxd rax, ecx.
        m = run_poll([0x66, 0x48, 0x63, 0xc1], {1: 0x80000000})
        self.assertEqual(m.reg[0], 0xFFFFFFFF80000000)
        ins, m2 = run_lz4([0x66, 0x48, 0x63, 0xc1], {1: 0x80000000})
        self.assertEqual(ins.bits, 64)
        self.assertEqual(m2.regs[0], 0xFFFFFFFF80000000)


if __name__ == "__main__":
    unittest.main()
