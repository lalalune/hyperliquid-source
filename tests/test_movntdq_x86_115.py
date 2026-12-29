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


def run(raw, xmm0=0, xmm1=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def pack(*values):
    return sum(f32(value) << (32 * index) for index, value in enumerate(values))



class MovNtDqTests(unittest.TestCase):
    def test_movntdq_stores_128_bits(self):
        # 66 0f e7 03: movntdq [rbx], xmm0
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RBX] = x86_115.HEAP_BASE
        machine.xmm[0] = 0x0123456789ABCDEFFEDCBA9876543210
        machine.step(x86_115.decode(window([0x66, 0x0F, 0xE7, 0x03]), 0))
        self.assertEqual(machine.memory.read(x86_115.HEAP_BASE, 16),
                         0x0123456789ABCDEFFEDCBA9876543210)

    def test_register_and_plain_forms_rejected(self):
        for raw in ([0x66, 0x0F, 0xE7, 0xC1], [0x0F, 0xE7, 0x03]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
