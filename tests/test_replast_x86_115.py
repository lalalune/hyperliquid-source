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



class ReplastTests(unittest.TestCase):
    def test_last_repeat_prefix_wins(self):
        row = x86_115.decode(window([0xF2, 0xF3, 0xA4]), 0)  # rep movsb
        self.assertEqual((row.op, row.target, row.size), ("movs", 1, 3))
        row = x86_115.decode(window([0xF3, 0xF2, 0xA6]), 0)  # repne cmpsb
        self.assertEqual((row.op, row.target), ("cmps", 2))
        row = x86_115.decode(window([0xF2, 0xF3, 0xA6]), 0)  # repe cmpsb
        self.assertEqual((row.op, row.target), ("cmps", 1))
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF3, 0xF2, 0xA4]), 0)  # repne movsb
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF2, 0xA4]), 0)

    def test_rep_movsb_steps(self):
        m = x86_115.Machine(None)
        src, dst = x86_115.STACK_TOP - 0x100, x86_115.STACK_TOP - 0x80
        m.memory.put_bytes(src, b"abc")
        m.regs[6], m.regs[7], m.regs[1] = src, dst, 3  # rsi, rdi, rcx
        m.step(x86_115.decode(window([0xF2, 0xF3, 0xA4]), 0))
        self.assertEqual(m.memory.bytes_at(dst, 3), b"abc")
        self.assertEqual((m.regs[6], m.regs[7], m.regs[1]), (src + 3, dst + 3, 0))


if __name__ == "__main__":
    unittest.main()
