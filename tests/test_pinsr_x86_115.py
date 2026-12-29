import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine



class PinsrTests(unittest.TestCase):
    def test_pinsrb_lane(self):
        # 66 0f 3a 20 c0 05: pinsrb xmm0, eax, 5
        got = run([0x66, 0x0F, 0x3A, 0x20, 0xC0, 5], 0, 0, {0: 0x11223344}).xmm[0]
        self.assertEqual(got, 0x44 << 40)

    def test_pinsrd_keeps_other_lanes(self):
        # 66 0f 3a 22 c0 02: pinsrd xmm0, eax, 2
        got = run([0x66, 0x0F, 0x3A, 0x22, 0xC0, 2], (1 << 128) - 1, 0,
                  {0: 0xDEADBEEF}).xmm[0]
        self.assertEqual(got, ((1 << 128) - 1) ^ (0xFFFFFFFF << 64) | 0xDEADBEEF << 64)

    def test_pinsrq_lane(self):
        # 66 48 0f 3a 22 c0 01: pinsrq xmm0, rax, 1
        got = run([0x66, 0x48, 0x0F, 0x3A, 0x22, 0xC0, 1], 0, 0,
                  {0: 0x0123456789ABCDEF}).xmm[0]
        self.assertEqual(got, 0x0123456789ABCDEF << 64)


if __name__ == "__main__":
    unittest.main()
