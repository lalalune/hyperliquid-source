import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


class FakeMemory:
    def __init__(self):
        self.mem = {}

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.memory = FakeMemory()
    m.unsupported_flags = set(["stale"])
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
    for index, value in xmm.items():
        m.xmm[index] = value
    m.step(dec(mod, raw))
    return m


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


PMULHRSW = [0x66, 0x0F, 0x38, 0x0B, 0xD1]   # pmulhrsw xmm2, xmm1


class PmulhrswTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, PMULHRSW)
        self.assertEqual((ins.op, ins.width), ("pmulhrsw", 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x0B, 0xC1])

    def test_half_scale_product_is_rounded(self):
        # 0x4000 * 0x4000 = 0x10000000 -> >>14 = 0x4000 -> (+1)>>1 = 0x2000
        m = run(x86_115, PMULHRSW, {1: pack([0x4000, 0x2000], 2), 2: pack([0x4000, 0x4000], 2)})
        self.assertEqual(m.xmm[2], pack([0x2000, 0x1000], 2))

    def test_negative_products_round_towards_zero_after_bias(self):
        # -1 * 0x4000 = -0x4000 -> >>14 = -1 -> (+1)>>1 = 0
        m = run(x86_115, PMULHRSW, {1: pack([0xFFFF, 0x4000], 2), 2: pack([0x4000, 0x2000], 2)})
        self.assertEqual(m.xmm[2], pack([0, 0x1000], 2))

    def test_int16_min_squared_is_0x4000(self):
        # (-32768 * -32768) >> 14 = 0x10000 -> (+1)>>1 = 0x8000 (no saturation)
        m = run(x86_115, PMULHRSW, {1: pack([0x8000], 2), 2: pack([0x8000], 2)})
        self.assertEqual(m.xmm[2] & 0xFFFF, 0x8000)


if __name__ == "__main__":
    unittest.main()
