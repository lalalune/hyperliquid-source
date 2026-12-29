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


def fbits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class EnterwTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[4] = x86_115.STACK_TOP - 0x100  # rsp
        m.regs[5] = 0x1122334455667788          # rbp
        return m

    def test_enterw_level0(self):
        m = self.machine()
        rsp0 = m.regs[4]
        m.step(x86_115.decode(window([0x66, 0xC8, 0x20, 0, 0]), 0))
        frame = rsp0 - 2
        self.assertEqual(m.memory.read(frame, 2), 0x7788)
        self.assertEqual(m.regs[5], 0x1122334455660000 | (frame & 0xFFFF))
        self.assertEqual(m.regs[4], frame - 0x20)

    def test_leavew(self):
        m = x86_115.Machine(None)
        frame = x86_115.STACK_TOP - 0x100
        m.regs[5] = frame
        m.regs[4] = frame - 0x40
        m.memory.write(frame, 2, 0x1234)
        m.step(x86_115.decode(window([0x66, 0xC9]), 0))  # leavew
        self.assertEqual(m.regs[5], (frame & ~0xFFFF) | 0x1234)
        self.assertEqual(m.regs[4], frame + 2)

    def test_plain_enter_leave_still_64_bit(self):
        m = self.machine()
        rsp0 = m.regs[4]
        m.step(x86_115.decode(window([0xC8, 8, 0, 0]), 0))  # enter 8, 0
        self.assertEqual(m.memory.read(rsp0 - 8, 8), 0x1122334455667788)
        self.assertEqual((m.regs[5], m.regs[4]), (rsp0 - 8, rsp0 - 16))


if __name__ == "__main__":
    unittest.main()
