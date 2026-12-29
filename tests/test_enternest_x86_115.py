import pathlib
import struct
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


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))



class EnternestTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[4] = x86_115.STACK_TOP - 0x100   # rsp
        m.regs[5] = x86_115.STACK_TOP - 0x80    # rbp
        return m

    def test_level2_display(self):
        m = self.machine()
        old_rbp, rsp0 = m.regs[5], m.regs[4]
        m.memory.write(old_rbp - 8, 8, 0x1122334455667788)
        m.step(x86_115.decode(window([0xC8, 16, 0, 2]), 0))  # enter 16, 2
        frame = rsp0 - 8
        self.assertEqual(m.memory.read(frame, 8), old_rbp)
        self.assertEqual(m.memory.read(frame - 8, 8), 0x1122334455667788)
        self.assertEqual(m.memory.read(frame - 16, 8), frame)
        self.assertEqual((m.regs[5], m.regs[4]), (frame, frame - 32))

    def test_level1_and_level0(self):
        m = self.machine()
        old_rbp, rsp0 = m.regs[5], m.regs[4]
        m.step(x86_115.decode(window([0xC8, 0, 0, 1]), 0))  # enter 0, 1
        frame = rsp0 - 8
        self.assertEqual(m.memory.read(frame, 8), old_rbp)
        self.assertEqual(m.memory.read(frame - 8, 8), frame)
        self.assertEqual((m.regs[5], m.regs[4]), (frame, frame - 8))
        m = self.machine()
        m.step(x86_115.decode(window([0xC8, 8, 0, 0]), 0))  # enter 8, 0
        self.assertEqual((m.regs[5], m.regs[4]), (rsp0 - 8, rsp0 - 16))


if __name__ == "__main__":
    unittest.main()
