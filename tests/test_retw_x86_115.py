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



class RetwTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[4] = x86_115.STACK_TOP - 0x100  # rsp
        return m

    def test_retw_pops_two_bytes(self):
        m = self.machine()
        rsp0 = m.regs[4]
        m.memory.write(rsp0, 8, 0x1122334455667788)
        target = m.step(x86_115.decode(window([0x66, 0xC3]), 0))
        self.assertEqual((target, m.regs[4]), (0x7788, rsp0 + 2))
        m = self.machine()
        m.memory.write(rsp0, 8, 0x1122334455667788)
        target = m.step(x86_115.decode(window([0x66, 0xC2, 8, 0]), 0))
        self.assertEqual((target, m.regs[4]), (0x7788, rsp0 + 2 + 8))

    def test_callw_and_jmpw_truncate_target(self):
        m = self.machine()
        rsp0 = m.regs[4]
        m.regs[0] = 0x1122334455667721
        m.real = frozenset((0x7721,))
        target = m.step(x86_115.decode(window([0x66, 0xFF, 0xD0]), 0))
        self.assertEqual(target, 0x7721)  # call ax
        self.assertEqual(m.regs[4], rsp0 - 2)
        self.assertEqual(m.memory.read(rsp0 - 2, 2), 3)
        m = self.machine()
        m.regs[0] = 0x1122334455667721
        target = m.step(x86_115.decode(window([0x66, 0xFF, 0xE0]), 0))
        self.assertEqual((target, m.regs[4]), (0x7721, rsp0))  # jmp ax


if __name__ == "__main__":
    unittest.main()
