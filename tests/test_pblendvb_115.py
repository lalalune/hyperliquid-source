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


PBLENDVB = [0x66, 0x0F, 0x38, 0x10, 0xD1]   # 66 0F 38 10 D1: xmm2 <- blend(xmm2, xmm1, mask in xmm0)


class PblendvbTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, PBLENDVB)
        self.assertEqual((ins.op, ins.width), ("pblendvb", 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x10, 0xC1])

    def test_all_mask_bits_clear_keeps_destination(self):
        m = run(x86_115, PBLENDVB, {0: 0x00, 1: 0x1122334455667788AABBCCDDEEFF0011, 2: 0x00112233445566778899AABBCCDDEEFF})
        self.assertEqual(m.xmm[2], 0x00112233445566778899AABBCCDDEEFF)

    def test_all_mask_bits_set_takes_source(self):
        mask = 0x80808080808080808080808080808080
        m = run(x86_115, PBLENDVB, {0: mask, 1: 0xFEDCBA9876543210FEDCBA9876543210, 2: 0})
        self.assertEqual(m.xmm[2], 0xFEDCBA9876543210FEDCBA9876543210)

    def test_mask_is_per_byte_not_per_quadword(self):
        # alternating mask bytes: 0x80 0x00 0x80 0x00 ...
        mask = 0x80008000800080008000800080008000
        source = 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        m = run(x86_115, PBLENDVB, {0: mask, 1: source, 2: 0})
        expected = 0
        for i in range(16):
            byte = 0xAA if i % 2 == 1 else 0x00
            expected |= byte << (8 * i)
        self.assertEqual(m.xmm[2], expected)

    def test_zero_mask_selects_source_byte_zero(self):
        # byte 15 mask set, everything else clear: only the top byte comes from source
        m = run(x86_115, PBLENDVB, {0: 0x80 << 120, 1: 0xAA << 120, 2: 0})
        self.assertEqual(m.xmm[2], 0xAA << 120)


if __name__ == "__main__":
    unittest.main()
