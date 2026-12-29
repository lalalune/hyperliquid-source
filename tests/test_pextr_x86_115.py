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



class PextrTests(unittest.TestCase):
    X = sum(index << (8 * index) for index in range(16))

    def test_pextrb_zero_extends(self):
        # 66 0f 3a 14 c0 05: pextrb eax, xmm0, 5
        machine = run([0x66, 0x0F, 0x3A, 0x14, 0xC0, 5], self.X, 0, {0: (1 << 64) - 1})
        self.assertEqual(machine.regs[0], 5)

    def test_pextrd_lane(self):
        # 66 0f 3a 16 c0 02: pextrd eax, xmm0, 2
        machine = run([0x66, 0x0F, 0x3A, 0x16, 0xC0, 2], self.X, 0, {0: (1 << 64) - 1})
        self.assertEqual(machine.regs[0], 0x0B0A0908)

    def test_pextrq_lane(self):
        # 66 48 0f 3a 16 c0 01: pextrq rax, xmm0, 1
        machine = run([0x66, 0x48, 0x0F, 0x3A, 0x16, 0xC0, 1], self.X)
        self.assertEqual(machine.regs[0], 0x0F0E0D0C0B0A0908)


if __name__ == "__main__":
    unittest.main()
