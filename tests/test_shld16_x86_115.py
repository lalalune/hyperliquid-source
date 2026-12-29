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


def fbits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class Shld16Tests(unittest.TestCase):
    def test_count_above_16_undefined_refuses(self):
        for raw in ([0x66, 0x0F, 0xA4, 0xD8, 17],   # shld ax, bx, 17
                    [0x66, 0x0F, 0xAC, 0xD8, 17]):  # shrd ax, bx, 17
            with self.assertRaises(x86_115.Halt):
                run(raw, regs={0: 0x8001, 3: 0x1234})

    def test_count_16_defined(self):
        m = run([0x66, 0x0F, 0xA4, 0xD8, 16],
                regs={0: 0x1122334455668001, 3: 0x1234})
        self.assertEqual(m.regs[0], 0x1122334455661234)
        self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()
