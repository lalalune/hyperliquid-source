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


def run(raw, xmm0=0, xmm1=0, regs=None, xmm2=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def lanes(*values):
    return sum(value << (32 * index)
               for index, value in enumerate(values))


def halts(case, raw, size):
    row = x86_115.decode(window(raw), 0)
    case.assertEqual(row.size, size)
    with case.assertRaises(x86_115.Halt):
        x86_115.Machine(None).step(row)


class MovntssTests(unittest.TestCase):
    def test_store_low_dword(self):
        # f3 0f 2b 00: movntss [rax], xmm0
        m = x86_115.Machine(None)
        m.xmm[0] = 0x1122334455667788
        m.regs[0] = x86_115.HEAP_BASE
        m.step(x86_115.decode(window([0xF3, 0x0F, 0x2B, 0x00]), 0))
        self.assertEqual(
            m.memory.read(x86_115.HEAP_BASE, 4), 0x55667788)
        self.assertEqual(
            m.memory.read(x86_115.HEAP_BASE + 4, 4), 0)

    def test_register_destination_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF3, 0x0F, 0x2B, 0xC1]), 0)


if __name__ == "__main__":
    unittest.main()
