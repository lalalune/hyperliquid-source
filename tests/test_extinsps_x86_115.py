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



class ExtractInsertPsTests(unittest.TestCase):
    X = 0x44444444333333332222222211111111
    Y = 0xDDDDDDDDCCCCCCCCBBBBBBBBAAAAAAAA

    def test_extractps_lane(self):
        # 66 0f 3a 17 c0 02: extractps eax, xmm0, 2
        machine = run([0x66, 0x0F, 0x3A, 0x17, 0xC0, 2], self.X, 0, {0: (1 << 64) - 1})
        self.assertEqual(machine.regs[0], 0x33333333)

    def test_insertps_count_and_zero_mask(self):
        # 66 0f 3a 21 c1 61: insertps xmm0, xmm1, 0x61
        # count_s=1, count_d=2, zero mask lane 0
        got = run([0x66, 0x0F, 0x3A, 0x21, 0xC1, 0x61], self.X, self.Y).xmm[0]
        self.assertEqual(got, 0x44444444BBBBBBBB2222222200000000)


if __name__ == "__main__":
    unittest.main()
