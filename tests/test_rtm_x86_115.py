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


class RtmTests(unittest.TestCase):
    def step(self, machine, raw, va=0):
        return machine.step(x86_115.decode(window(raw), va))

    def test_xbegin_xend(self):
        # c7 f8 05000000: xbegin +5 (fallback at 11 from va 0);
        # f2/f3 0f 01 e8 toggle load tracking; 0f 01 d5: xend.
        machine = x86_115.Machine(None)
        row = x86_115.decode(
            window([0xC7, 0xF8, 5, 0, 0, 0]), 0)
        self.assertEqual((row.op, row.size, row.target),
                         ("xbegin", 6, 11))
        self.assertEqual(machine.step(row), 6)
        self.step(machine, [0xF2, 0x0F, 0x01, 0xE8])
        self.step(machine, [0xF3, 0x0F, 0x01, 0xE8])
        self.step(machine, [0x0F, 0x01, 0xD5])
        with self.assertRaises(x86_115.Halt):
            self.step(machine, [0x0F, 0x01, 0xD5])

    def test_xabort_redirects_to_fallback(self):
        # c6 f8 2a: xabort 0x2a sets EAX to the explicit-abort
        # status and jumps to the XBEGIN fallback.
        machine = x86_115.Machine(None)
        self.step(machine, [0xC7, 0xF8, 5, 0, 0, 0])
        target = self.step(machine, [0xC6, 0xF8, 0x2A])
        self.assertEqual(target, 11)
        self.assertEqual(machine.regs[0], 1 | 0x2A << 24)

    def test_xabort_outside_transaction(self):
        machine = x86_115.Machine(None)
        with self.assertRaises(x86_115.Halt):
            self.step(machine, [0xC6, 0xF8, 0x2A])


if __name__ == "__main__":
    unittest.main()
