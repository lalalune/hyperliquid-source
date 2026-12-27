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


DPPS = [0x66, 0x0F, 0x3A, 0x40, 0xD1, 0xF1]   # all lanes multiplied, lane 0 written


def f32(value):
    return int.from_bytes(__import__("struct").pack("<f", value), "little")


class DppsTests(unittest.TestCase):
    def test_decode_carries_the_mask(self):
        ins = dec(x86_115, DPPS)
        self.assertEqual((ins.op, ins.width, ins.target), ("dpps", 16, 0xF1))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x3A, 0x40, 0xC1, 0xF1])

    def test_dot_product_of_four_lanes_in_lane_zero(self):
        src = pack([f32(1.0), f32(2.0), f32(3.0), f32(4.0)], 4)
        dest = pack([f32(1.0), f32(1.0), f32(1.0), f32(1.0)], 4)
        m = run(x86_115, DPPS, {1: src, 2: dest})
        self.assertEqual(m.xmm[2], f32(10.0))

    def test_mask_selects_multiplied_and_written_lanes(self):
        # imm8 = 0x33: lanes 0,1 multiplied; lanes 0,1 written
        raw = [0x66, 0x0F, 0x3A, 0x40, 0xD1, 0x33]
        src = pack([f32(2.0), f32(3.0), f32(100.0), f32(100.0)], 4)
        dest = pack([f32(4.0), f32(5.0), f32(0.0), f32(0.0)], 4)
        m = run(x86_115, raw, {1: src, 2: dest})
        self.assertEqual(m.xmm[2], pack([f32(23.0), f32(23.0), f32(0.0), f32(0.0)], 4))


if __name__ == "__main__":
    unittest.main()
