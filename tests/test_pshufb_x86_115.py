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


PSHUFB = [0x66, 0x0F, 0x38, 0x00, 0xD1]   # pshufb xmm2, xmm1


class PshufbTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, PSHUFB)
        self.assertEqual((ins.op, ins.width), ("pshufb", 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x00, 0xC1])

    def test_identity_mask_keeps_every_byte(self):
        data = bytes(range(0x10, 0x20))
        m = run(x86_115, PSHUFB, {1: int.from_bytes(bytes(range(16)), "little"),
                                  2: int.from_bytes(data, "little")})
        self.assertEqual(m.xmm[2].to_bytes(16, "little"), data)

    def test_reverse_mask_reverses_the_bytes(self):
        data = bytes(range(0x10, 0x20))
        mask = bytes(15 - i for i in range(16))
        m = run(x86_115, PSHUFB, {1: int.from_bytes(mask, "little"),
                                  2: int.from_bytes(data, "little")})
        self.assertEqual(m.xmm[2].to_bytes(16, "little"), data[::-1])

    def test_high_bit_zeroes_the_lane(self):
        data = b"\xAA" * 16
        mask = bytes([0x80] * 16)
        m = run(x86_115, PSHUFB, {1: int.from_bytes(mask, "little"),
                                  2: int.from_bytes(data, "little")})
        self.assertEqual(m.xmm[2], 0)

    def test_mask_index_uses_low_nibble_only(self):
        # 0x7F has the high bit clear: index 0x0F is byte 15, not a fault
        data = bytes(range(16))
        mask = bytes([0x7F] * 16)
        m = run(x86_115, PSHUFB, {1: int.from_bytes(mask, "little"),
                                  2: int.from_bytes(data, "little")})
        self.assertEqual(m.xmm[2], int.from_bytes(b"\x0f" * 16, "little"))


if __name__ == "__main__":
    unittest.main()
