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



class MovDupTests(unittest.TestCase):
    SRC = 0x11111111 | 0x22222222 << 32 | 0x33333333 << 64 | 0x44444444 << 96

    def test_movddup_register(self):
        # f2 0f 12 c1: movddup xmm0, xmm1 duplicates the low qword
        low = self.SRC & (1 << 64) - 1
        self.assertEqual(run([0xF2, 0x0F, 0x12, 0xC1], self.SRC), low | low << 64)

    def test_movsldup(self):
        # f3 0f 12 c1: movsldup xmm0, xmm1 duplicates even dwords
        want = 0x11111111 | 0x11111111 << 32 | 0x33333333 << 64 | 0x33333333 << 96
        self.assertEqual(run([0xF3, 0x0F, 0x12, 0xC1], self.SRC), want)

    def test_movshdup(self):
        # f3 0f 16 c1: movshdup xmm0, xmm1 duplicates odd dwords
        want = 0x22222222 | 0x22222222 << 32 | 0x44444444 << 64 | 0x44444444 << 96
        self.assertEqual(run([0xF3, 0x0F, 0x16, 0xC1], self.SRC), want)


if __name__ == "__main__":
    unittest.main()
