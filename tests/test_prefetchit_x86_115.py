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



class PrefetchitTests(unittest.TestCase):
    def test_decode_and_step_hint(self):
        row = x86_115.decode(window([0xF3, 0x0F, 0x18, 0x00]), 0)  # prefetchit0 [rax]
        self.assertEqual((row.op, row.size), ("prefetchit0", 4))
        row = x86_115.decode(window([0xF3, 0x0F, 0x18, 0x08]), 0)  # prefetchit1 [rax]
        self.assertEqual((row.op, row.size), ("prefetchit1", 4))
        m = run([0xF3, 0x0F, 0x18, 0x00], xmm0=7, regs={0: 0x1234})
        self.assertEqual((m.regs[0], m.xmm[0]), (0x1234, 7))

    def test_reserved_forms_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF3, 0x0F, 0x18, 0xC0]), 0)  # register form
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF3, 0x0F, 0x18, 0x10]), 0)  # /2 reserved
        row = x86_115.decode(window([0x0F, 0x18, 0x00]), 0)  # prefetchnta unchanged
        self.assertEqual(row.op, "prefetchnta")


if __name__ == "__main__":
    unittest.main()
