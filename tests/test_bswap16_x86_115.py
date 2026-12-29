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



class Bswap16Tests(unittest.TestCase):
    def test_bswap_r16_undefined_refuses(self):
        row = x86_115.decode(window([0x66, 0x0F, 0xC8]), 0)
        self.assertEqual((row.op, row.size, row.width), ("bswap", 3, 2))
        with self.assertRaises(x86_115.Halt):
            run([0x66, 0x0F, 0xC8], regs={0: 0x1122334455667788})

    def test_bswap_r32_r64(self):
        m = run([0x0F, 0xC8], regs={0: 0x1122334455667788})
        self.assertEqual(m.regs[0], 0x88776655)
        m = run([0x48, 0x0F, 0xC8], regs={0: 0x1122334455667788})
        self.assertEqual(m.regs[0], 0x8877665544332211)


if __name__ == "__main__":
    unittest.main()
