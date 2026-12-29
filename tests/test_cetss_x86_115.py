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


class CetssTests(unittest.TestCase):
    def test_forms_decode_and_halt(self):
        cases = [
            ([0xF3, 0x0F, 0x01, 0xE8], "setssbsy"),
            ([0xF3, 0x0F, 0x01, 0xEA], "saveprevssp"),
            ([0xF3, 0x0F, 0x01, 0x28], "rstorssp"),
            ([0xF3, 0x0F, 0xAE, 0x30], "clrssbsy"),
        ]
        for raw, name in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual(row.op, name)
            with self.assertRaises(x86_115.Halt):
                run(raw)


if __name__ == "__main__":
    unittest.main()
