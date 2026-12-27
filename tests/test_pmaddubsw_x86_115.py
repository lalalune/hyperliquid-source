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


PMADDUBSW = [0x66, 0x0F, 0x38, 0x04, 0xD1]   # pmaddubsw xmm2, xmm1


class PmaddubswTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, PMADDUBSW)
        self.assertEqual((ins.op, ins.width), ("pmaddubsw", 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x04, 0xC1])

    def test_unsigned_dest_times_signed_source(self):
        # byte pair (200, 1) * (-1, 2) = -200 + 2 = -198
        m = run(x86_115, PMADDUBSW, {1: pack([0xFF, 2], 1), 2: pack([200, 1], 1)})
        self.assertEqual(m.xmm[2] & 0xFFFF, (-198) & 0xFFFF)

    def test_pair_sum_saturates_at_int16_bounds(self):
        # (255*-128) + (255*-128) = -65280 -> saturates to -32768
        m = run(x86_115, PMADDUBSW, {1: pack([0x80, 0x80], 1), 2: pack([255, 255], 1)})
        self.assertEqual(m.xmm[2] & 0xFFFF, 0x8000)
        # (255*127) + (255*127) = 64770 -> saturates to 32767
        m = run(x86_115, PMADDUBSW, {1: pack([127, 127], 1), 2: pack([255, 255], 1)})
        self.assertEqual(m.xmm[2] & 0xFFFF, 0x7FFF)

    def test_remaining_lanes_are_independent(self):
        m = run(x86_115, PMADDUBSW, {1: pack([1, 2, 3, 4], 1), 2: pack([5, 6, 7, 8], 1)})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, pack([1 * 5 + 2 * 6, 3 * 7 + 4 * 8], 2))


if __name__ == "__main__":
    unittest.main()
