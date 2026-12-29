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



class MaskMovDquTests(unittest.TestCase):
    def test_masked_bytes_stored_to_rdi(self):
        # 66 0f f7 c1: maskmovdqu xmm0, xmm1 (mask in xmm1, DS:RDI)
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RDI] = x86_115.HEAP_BASE
        machine.memory.write(x86_115.HEAP_BASE, 16,
                             0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)
        machine.xmm[0] = 0x00112233445566778899AABBCCDDEEFF
        machine.xmm[1] = sum((0x80 if i % 2 == 0 else 0x7F) << (8 * i)
                             for i in range(16))
        machine.step(x86_115.decode(window([0x66, 0x0F, 0xF7, 0xC1]), 0))
        want = bytes(0xFF - 0x11 * i if i % 2 == 0 else 0xAA
                     for i in range(16))
        self.assertEqual(machine.memory.bytes_at(x86_115.HEAP_BASE, 16), want)

    def test_memory_operand_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x66, 0x0F, 0xF7, 0x03]), 0)


if __name__ == "__main__":
    unittest.main()
