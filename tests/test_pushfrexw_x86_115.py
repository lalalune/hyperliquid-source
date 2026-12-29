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



class PushfrexwTests(unittest.TestCase):
    def test_decode_widths(self):
        row = x86_115.decode(window([0x66, 0x48, 0x9C]), 0)  # pushfq
        self.assertEqual((row.op, row.size, row.width), ("pushf", 3, 8))
        row = x86_115.decode(window([0x66, 0x9C]), 0)  # pushfw
        self.assertEqual((row.op, row.width), ("pushf", 2))
        row = x86_115.decode(window([0x66, 0x48, 0x9D]), 0)  # popfq
        self.assertEqual((row.op, row.width), ("popf", 8))

    def test_step_push_pop_64(self):
        rsp0 = x86_115.STACK_TOP - 0x100
        m = run([0x66, 0x48, 0x9C], regs={4: rsp0})
        self.assertEqual(m.regs[4], rsp0 - 8)
        self.assertEqual(m.memory.read(rsp0 - 8, 8), 0x202)  # reserved + IF
        m = x86_115.Machine(None)
        m.regs[4] = rsp0
        m.memory.write(rsp0, 8, 0x203)  # CF set
        m.step(x86_115.decode(window([0x66, 0x48, 0x9D]), 0))
        self.assertEqual((m.regs[4], m.cf), (rsp0 + 8, True))


if __name__ == "__main__":
    unittest.main()
