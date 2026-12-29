import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None, xmm2=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(*values):
    # values are dwords low-to-high
    return sum(value << (32 * index)
               for index, value in enumerate(values))


class XgetbvTests(unittest.TestCase):
    def step(self, machine, raw):
        machine.step(x86_115.decode(window(raw), 0))

    def test_xcr0_roundtrip(self):
        # 0f 01 d0/d1: xgetbv/xsetbv. XCR0 resets to 1 (the
        # x87 bit); a written value reads back in EDX:EAX.
        machine = x86_115.Machine(None)
        machine.regs[1] = 0
        self.step(machine, [0x0F, 0x01, 0xD0])
        self.assertEqual((machine.regs[0], machine.regs[2]), (1, 0))
        machine.regs[0] = 0x7
        machine.regs[2] = 0
        self.step(machine, [0x0F, 0x01, 0xD1])
        machine.regs[0] = machine.regs[2] = 0xDEAD
        self.step(machine, [0x0F, 0x01, 0xD0])
        self.assertEqual((machine.regs[0], machine.regs[2]), (7, 0))

    def test_bad_selector_and_clear_x87_bit(self):
        machine = x86_115.Machine(None)
        machine.regs[1] = 1
        with self.assertRaises(x86_115.Halt):
            self.step(machine, [0x0F, 0x01, 0xD0])
        machine.regs[1] = 0
        machine.regs[0] = 0x6
        with self.assertRaises(x86_115.Halt):
            self.step(machine, [0x0F, 0x01, 0xD1])


if __name__ == "__main__":
    unittest.main()
