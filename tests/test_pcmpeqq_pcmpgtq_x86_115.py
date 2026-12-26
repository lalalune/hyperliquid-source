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
    m.unsupported_flags = set()
    for index, value in xmm.items():
        m.xmm[index] = value
    m.step(dec(mod, raw))
    return m


ALL = (1 << 64) - 1


class PcmpqTests(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(dec(x86_115, [0x66, 0x0F, 0x38, 0x29, 0xC1]).op, "pcmpeqq")
        self.assertEqual(dec(x86_115, [0x66, 0x0F, 0x38, 0x37, 0xC1]).op, "pcmpgtq")
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x29, 0xC1])

    def test_pcmpeqq_compares_whole_qwords(self):
        # low qwords equal, high qwords differ only in the top bit
        left = 7 | (1 << 127)
        right = 7 | (0 << 127)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x29, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], ALL)

    def test_pcmpeqq_compares_lanes_independently(self):
        # low qwords 1 vs 2 differ; the high qwords are both zero and match
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x29, 0xC1], {0: 1, 1: 2})
        self.assertEqual(m.xmm[0], ALL << 64)

    def test_pcmpgtq_is_signed(self):
        # 0xFFFFFFFFFFFFFFFF is -1, not the largest qword: not greater than 1
        left = (1 << 64) - 1 | (5 << 64)
        right = 1 | (3 << 64)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x37, 0xC1], {0: left, 1: right})
        self.assertEqual(m.xmm[0], ALL << 64)

    def test_pcmpgtq_unsigned_looking_big_values_are_negative(self):
        # 0x8000000000000000 is the most negative qword: greater than nothing
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x37, 0xC1],
                {0: 1 << 63, 1: 0})
        self.assertEqual(m.xmm[0], 0)


if __name__ == "__main__":
    unittest.main()
