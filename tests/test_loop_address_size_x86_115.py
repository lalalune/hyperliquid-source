import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


RCX = 1


class LoopAddressSizeTests(unittest.TestCase):
    def step(self, raw, rcx, zf=False):
        machine = x86_115.Machine(None)
        machine.regs[RCX] = rcx
        machine.zf = zf
        return machine, machine.step(x86_115.decode(window(raw), 0))

    def test_67_loop_decrements_ecx_and_zero_extends_rcx(self):
        # 67 e2 00 at VA 0: loopl +0, next is 3.
        machine, nxt = self.step([0x67, 0xE2, 0x00], 0x1_00000002)
        self.assertEqual(machine.regs[RCX], 1)
        self.assertEqual(nxt, 3)

    def test_67_loop_wraps_ecx(self):
        machine, nxt = self.step([0x67, 0xE2, 0x00], 0x1_00000000)
        self.assertEqual(machine.regs[RCX], 0xFFFFFFFF)
        self.assertEqual(nxt, 3)

    def test_67_loop_not_taken_when_ecx_reaches_zero(self):
        machine, nxt = self.step([0x67, 0xE2, 0xFE], 0x5_00000001)
        self.assertEqual(machine.regs[RCX], 0)
        self.assertEqual(nxt, 3)

    def test_67_jecxz_tests_ecx_only(self):
        machine, nxt = self.step([0x67, 0xE3, 0xFE], 0x1_00000000)
        self.assertEqual(machine.regs[RCX], 0x1_00000000)
        self.assertEqual(nxt, 1)
        _, nxt = self.step([0x67, 0xE3, 0xFE], 0x1)
        self.assertEqual(nxt, 3)

    def test_67_loope_loopne_use_ecx(self):
        machine, nxt = self.step([0x67, 0xE1, 0x00], 0x1_00000002, zf=True)
        self.assertEqual((machine.regs[RCX], nxt), (1, 3))
        machine, nxt = self.step([0x67, 0xE0, 0x00], 0x1_00000002, zf=True)
        self.assertEqual((machine.regs[RCX], nxt), (1, 3))

    def test_plain_loop_still_uses_full_rcx(self):
        machine, nxt = self.step([0xE2, 0x00], 0x1_00000000)
        self.assertEqual(machine.regs[RCX], 0xFFFFFFFF)
        self.assertEqual(nxt, 2)

    def test_67_elsewhere_still_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x67, 0x89, 0xD8]), 0)


if __name__ == "__main__":
    unittest.main()
