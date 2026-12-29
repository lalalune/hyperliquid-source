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


class UdTests(unittest.TestCase):
    def test_ud0_ud1_int1(self):
        # 0f ff c1: ud0; 0f b9 c1: ud1; f1: int1. All decode
        # with their operand length and halt like int3/ud2.
        for raw, name, size in (([0x0F, 0xFF, 0xC1], "ud0", 3),
                                ([0x0F, 0xB9, 0xC1], "ud1", 3),
                                ([0xF1], "int1", 1)):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), (name, size))
            with self.assertRaises(x86_115.Halt):
                run(raw)


if __name__ == "__main__":
    unittest.main()
