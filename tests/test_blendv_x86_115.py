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


BLENDVPS = [0x66, 0x0F, 0x38, 0x14, 0xD1]   # blendvps xmm2, xmm1 (mask xmm0)
BLENDVPD = [0x66, 0x0F, 0x38, 0x15, 0xD1]   # blendvpd xmm2, xmm1 (mask xmm0)


class BlendvTests(unittest.TestCase):
    def test_decode_both(self):
        for raw, op in ((BLENDVPS, "blendvps"), (BLENDVPD, "blendvpd")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x14, 0xC1])

    def test_dword_lanes_follow_mask_sign_bits(self):
        mask = pack([0x80000000, 0, 0x80000000, 1], 4)
        m = run(x86_115, BLENDVPS, {0: mask, 1: pack([10, 20, 30, 40], 4),
                                    2: pack([1, 2, 3, 4], 4)})
        self.assertEqual(m.xmm[2], pack([10, 2, 30, 4], 4))

    def test_low_bit_only_mask_does_not_select_the_source(self):
        # mask lane value 1 has the sign bit clear: destination wins
        m = run(x86_115, BLENDVPS, {0: pack([1, 1, 1, 1], 4), 1: pack([9, 9, 9, 9], 4), 2: 0})
        self.assertEqual(m.xmm[2], 0)

    def test_qword_lanes_follow_mask_sign_bits(self):
        mask = pack([0x8000000000000000, 0x7FFFFFFFFFFFFFFF], 8)
        m = run(x86_115, BLENDVPD, {0: mask, 1: pack([10, 20], 8), 2: pack([1, 2], 8)})
        self.assertEqual(m.xmm[2], pack([10, 2], 8))


if __name__ == "__main__":
    unittest.main()
