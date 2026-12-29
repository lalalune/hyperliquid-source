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



class EretfredTests(unittest.TestCase):
    def test_decode_eretu_erets(self):
        row = x86_115.decode(window([0xF3, 0x0F, 0x01, 0xCA]), 0)
        self.assertEqual((row.op, row.size), ("eretu", 4))
        row = x86_115.decode(window([0xF3, 0x0F, 0x01, 0xCB]), 0)
        self.assertEqual((row.op, row.size), ("erets", 4))
        with self.assertRaises(x86_115.Halt):
            run([0xF3, 0x0F, 0x01, 0xCA])  # privileged return not modeled

    def test_other_prefixes_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x01, 0xCA]), 0)  # plain form is CLAC space
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF2, 0x0F, 0x01, 0xCA]), 0)


if __name__ == "__main__":
    unittest.main()
