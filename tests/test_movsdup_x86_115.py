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


MOVSLDUP = [0xF3, 0x0F, 0x12, 0xD1]   # movsldup xmm2, xmm1
MOVSHDUP = [0xF3, 0x0F, 0x16, 0xD1]   # movshdup xmm2, xmm1
MOVDDUP = [0xF2, 0x0F, 0x12, 0xD1]    # movddup xmm2, xmm1


class MovsdupTests(unittest.TestCase):
    def test_decode_all_three(self):
        for raw, op, width in ((MOVSLDUP, "movsldup", 16), (MOVSHDUP, "movshdup", 16),
                               (MOVDDUP, "movddup", 8)):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, width))

    def test_plain_0f12_still_decodes_as_movhlps(self):
        ins = dec(x86_115, [0x0F, 0x12, 0xD1])
        self.assertEqual(ins.op, "movhlps")

    def test_movsldup_duplicates_low_dwords(self):
        m = run(x86_115, MOVSLDUP, {1: pack([1, 2, 3, 4], 4), 2: 0})
        self.assertEqual(m.xmm[2], pack([1, 1, 3, 3], 4))

    def test_movshdup_duplicates_high_dwords(self):
        m = run(x86_115, MOVSHDUP, {1: pack([1, 2, 3, 4], 4), 2: 0})
        self.assertEqual(m.xmm[2], pack([2, 2, 4, 4], 4))

    def test_movddup_duplicates_low_qword(self):
        m = run(x86_115, MOVDDUP, {1: pack([0x1122334455667788, 0x99AABBCCDDEEFF00], 8), 2: 0})
        self.assertEqual(m.xmm[2], pack([0x1122334455667788, 0x1122334455667788], 8))


if __name__ == "__main__":
    unittest.main()
