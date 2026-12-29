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


def run(raw, xmm1=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    machine.xmm[1] = xmm1
    machine.step(x86_115.decode(window(raw), 0))
    return machine.xmm[0]


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class LddquTests(unittest.TestCase):
    def test_lddqu_loads_m128(self):
        # f2 0f f0 03: lddqu xmm0, [rbx]
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RBX] = x86_115.HEAP_BASE
        machine.memory.write(x86_115.HEAP_BASE, 16, 0x0123456789ABCDEFFEDCBA9876543210)
        machine.step(x86_115.decode(window([0xF2, 0x0F, 0xF0, 0x03]), 0))
        self.assertEqual(machine.xmm[0], 0x0123456789ABCDEFFEDCBA9876543210)

    def test_register_operand_rejected(self):
        # f2 0f f0 c1: the register form is #UD.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF2, 0x0F, 0xF0, 0xC1]), 0)

    def test_lock_prefix_rejected(self):
        # f0 f2 0f f0 03: LOCK before the mandatory F2 is #UD.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF0, 0xF2, 0x0F, 0xF0, 0x03]), 0)

    def test_segment_prefix_rejected(self):
        # 2e f2 0f f0 03: a CS segment prefix is not silently dropped.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x2E, 0xF2, 0x0F, 0xF0, 0x03]), 0)

    def test_doubled_mandatory_prefix_rejected(self):
        # f2 f2 0f f0 03: the mandatory prefix must appear once.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF2, 0xF2, 0x0F, 0xF0, 0x03]), 0)

    def test_plain_0f_f0_stays_undecodable(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0xF0, 0x03]), 0)


if __name__ == "__main__":
    unittest.main()
