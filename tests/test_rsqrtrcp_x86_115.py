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



class RsqrtrcpTests(unittest.TestCase):
    def test_decode_and_halt(self):
        for raw, op, width in (([0x0F, 0x52, 0xC1], "rsqrtps", 16),
                               ([0xF3, 0x0F, 0x52, 0xC1], "rsqrtss", 4),
                               ([0x0F, 0x53, 0xC1], "rcpps", 16),
                               ([0xF3, 0x0F, 0x53, 0xC1], "rcpss", 4)):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size, row.width), (op, len(raw), width))
            with self.assertRaises(x86_115.Halt):
                x86_115.Machine(None).step(row)

    def test_reserved_prefixes_rejected(self):
        for raw in ([0x66, 0x0F, 0x52, 0xC1], [0xF2, 0x0F, 0x53, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
