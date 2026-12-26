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


class PtestTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, [0x66, 0x0F, 0x38, 0x17, 0xC1])
        self.assertEqual((ins.op, ins.width), ("ptest", 16))
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x17, 0xC1])

    def test_disjoint_operands_set_zf_and_clear_af_of_sf_pf(self):
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x17, 0xC1], {0: 0x0F, 1: 0xF0})
        self.assertTrue(m.zf)
        self.assertFalse(m.cf)
        self.assertFalse(m.sf or m.of or m.af or m.pf)

    def test_shared_bits_clear_zf(self):
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x17, 0xC1], {0: 0xFF, 1: 0x01})
        self.assertFalse(m.zf)
        # every bit of the destination (0xFF) is not in the source (0x01)
        self.assertFalse(m.cf)

    def test_cf_when_destination_is_a_subset_of_the_source(self):
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x17, 0xC1], {0: 0x01, 1: 0xFF})
        self.assertFalse(m.zf)
        self.assertTrue(m.cf)

    def test_zero_destination_sets_both_and_clears_stale_state(self):
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x17, 0xC1], {0: 0, 1: 0xFFFF})
        self.assertTrue(m.zf)
        self.assertTrue(m.cf)
        self.assertEqual(m.unsupported_flags, set())

    def test_destination_unchanged(self):
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x17, 0xC1], {0: 0x1234, 1: 0xFF00})
        self.assertEqual(m.xmm[0], 0x1234)


if __name__ == "__main__":
    unittest.main()
