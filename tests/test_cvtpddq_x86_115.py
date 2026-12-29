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



class CvtPdDqTests(unittest.TestCase):
    def test_cvtdq2pd(self):
        # f3 0f e6 c1: cvtdq2pd xmm0, xmm1 (low two dwords only)
        src = 3 | 0xFFFFFFFC << 32 | 0xDEADBEEF << 64
        self.assertEqual(run([0xF3, 0x0F, 0xE6, 0xC1], src), f64(3.0) | f64(-4.0) << 64)

    def test_cvttpd2dq_truncates_and_zeroes_high(self):
        # 66 0f e6 c1: cvttpd2dq xmm0, xmm1
        src = f64(1.9) | f64(-1.9) << 64
        self.assertEqual(run([0x66, 0x0F, 0xE6, 0xC1], src), 1 | 0xFFFFFFFF << 32)

    def test_cvtpd2dq_rounds_nearest_even(self):
        # f2 0f e6 c1: cvtpd2dq xmm0, xmm1 (MXCSR power-on rounding)
        src = f64(2.5) | f64(3.5) << 64
        self.assertEqual(run([0xF2, 0x0F, 0xE6, 0xC1], src), 2 | 4 << 32)

    def test_indefinite_for_nan_and_overflow(self):
        src = 0x7FF8000000000000 | f64(3.0e9) << 64
        want = 0x80000000 | 0x80000000 << 32
        self.assertEqual(run([0x66, 0x0F, 0xE6, 0xC1], src), want)
        self.assertEqual(run([0xF2, 0x0F, 0xE6, 0xC1], src), want)

    def test_cvtdq2pd_memory_source_at_end_of_stack(self):
        # f3 0f e6 03: cvtdq2pd xmm0, [rbx] with the m64 source as the
        # last 8 readable bytes of the stack mapping.
        machine = x86_115.Machine(None)
        addr = x86_115.STACK_TOP - 8
        machine.memory.write(addr, 8, 3 | 0xFFFFFFFC << 32)
        machine.regs[x86_115.RBX] = addr
        row = x86_115.decode(window([0xF3, 0x0F, 0xE6, 0x03]), 0)
        self.assertEqual(row.width, 8)
        machine.step(row)
        self.assertEqual(machine.xmm[0], f64(3.0) | f64(-4.0) << 64)

    def test_plain_0f_e6_stays_undecodable(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0xE6, 0xC1]), 0)


if __name__ == "__main__":
    unittest.main()
