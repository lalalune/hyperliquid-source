import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu  # noqa: E402
import hyperliquidity_seed_115 as mod  # noqa: E402


class StubImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)

    def fetch(self, va):
        return cpu.decode(self.data, va, va)

    def read_only(self, va):
        return None


def machine(raw):
    m = mod.Machine(StubImage(raw))
    m.xmm[1] = struct.pack("<4I", 10, 20, 30, 40)
    m.step()
    return m


class PshufTests(unittest.TestCase):
    def test_pshufd_completes(self):
        # 66 0f 70 c1 1b = pshufd xmm0, xmm1, 0x1b (reverse dwords)
        m = machine([0x66, 0x0F, 0x70, 0xC1, 0x1B])
        self.assertEqual(struct.unpack("<4I", m.xmm[0]), (40, 30, 20, 10))

    def test_pshufhw_completes(self):
        # f3 0f 70 c1 1b = pshufhw xmm0, xmm1, 0x1b
        m = machine([0xF3, 0x0F, 0x70, 0xC1, 0x1B])
        self.assertEqual(m.xmm[0][:8], struct.pack("<2I", 10, 20))
        self.assertEqual(struct.unpack("<4H", m.xmm[0][8:]),
                         struct.unpack("<4H", struct.pack("<2I", 30, 40))[::-1])

    def test_pshuflw_completes(self):
        # f2 0f 70 c1 1b = pshuflw xmm0, xmm1, 0x1b
        m = machine([0xF2, 0x0F, 0x70, 0xC1, 0x1B])
        self.assertEqual(struct.unpack("<4H", m.xmm[0][:8]),
                         struct.unpack("<4H", struct.pack("<2I", 10, 20))[::-1])
        self.assertEqual(m.xmm[0][8:], struct.pack("<2I", 30, 40))


if __name__ == "__main__":
    unittest.main()
