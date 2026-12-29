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
    return sum(value << (32 * index)
               for index, value in enumerate(values))


class SyshaltTests(unittest.TestCase):
    def test_forms_decode_and_halt(self):
        cases = [
            ([0xF4], "hlt", 1), ([0xFA], "cli", 1),
            ([0xFB], "sti", 1), ([0xCF], "iret", 1),
            ([0xCD, 0x80], "int", 2),
            ([0xE4, 0x60], "in", 2), ([0xE5, 0x60], "in", 2),
            ([0xE6, 0x60], "out", 2), ([0xE7, 0x60], "out", 2),
            ([0xEC], "in", 1), ([0xED], "in", 1),
            ([0xEE], "out", 1), ([0xEF], "out", 1),
        ]
        for raw, name, size in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), (name, size))
            with self.assertRaises(x86_115.Halt):
                run(raw)


if __name__ == "__main__":
    unittest.main()
