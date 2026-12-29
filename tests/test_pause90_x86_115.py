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



class Pause90Tests(unittest.TestCase):
    def test_pause_decodes_and_steps_as_hint(self):
        row = x86_115.decode(window([0xF3, 0x90]), 0)
        self.assertEqual((row.op, row.size), ("pause", 2))
        m = run([0xF3, 0x90], xmm0=7, regs={0: 0x1234})
        self.assertEqual((m.regs[0], m.xmm[0]), (0x1234, 7))

    def test_xchg_ax_ax_and_plain_nop(self):
        row = x86_115.decode(window([0x66, 0x90]), 0)
        self.assertEqual((row.op, row.size, row.width), ("xchg", 2, 2))
        self.assertEqual((row.a, row.b), (("r", 0), ("r", 0)))
        m = run([0x66, 0x90], regs={0: 0x12345678})
        self.assertEqual(m.regs[0], 0x12345678)
        row = x86_115.decode(window([0x90]), 0)
        self.assertEqual((row.op, row.size), ("nop", 1))
        row = x86_115.decode(window([0x48, 0x90]), 0)  # xchg rax, rax
        self.assertEqual((row.op, row.width), ("xchg", 8))


if __name__ == "__main__":
    unittest.main()
