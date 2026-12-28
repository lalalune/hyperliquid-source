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


PSUBB = [0x66, 0x0F, 0xF8, 0xD1]   # psubb xmm2, xmm1
PSUBW = [0x66, 0x0F, 0xF9, 0xD1]
PSUBD = [0x66, 0x0F, 0xFA, 0xD1]
PSUBQ = [0x66, 0x0F, 0xFB, 0xD1]


class PsubTests(unittest.TestCase):
    def test_decode_all_four(self):
        for raw, op in ((PSUBB, "psubb"), (PSUBW, "psubw"), (PSUBD, "psubd"), (PSUBQ, "psubq")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        for raw in ([0x0F, 0xF8, 0xC1], [0x0F, 0xF9, 0xC1],
                    [0x0F, 0xFA, 0xC1], [0x0F, 0xFB, 0xC1]):
            with self.subTest(raw=raw):
                with self.assertRaises(Exception):
                    dec(x86_115, raw)

    def test_f2_or_f3_prefix_is_not_a_psub_form(self):
        for prefix in (0xF2, 0xF3):
            for opcode in (0xF8, 0xF9, 0xFA, 0xFB):
                raw = [0x66, prefix, 0x0F, opcode, 0xD1]
                with self.subTest(raw=raw):
                    with self.assertRaises(Exception):
                        dec(x86_115, raw)

    def test_psubb_wraps_within_a_byte(self):
        # 3 - 5 wraps to 0xFE; 0 - 1 wraps to 0xFF
        m = run(x86_115, PSUBB, {1: pack([5, 1, 0x80], 1), 2: pack([3, 0, 0x80], 1)})
        self.assertEqual(m.xmm[2], pack([0xFE, 0xFF, 0x00], 1))

    def test_psubw_wraps_within_a_word(self):
        m = run(x86_115, PSUBW, {1: pack([0x0005, 0x8000], 2), 2: pack([0x0003, 0x0001], 2)})
        self.assertEqual(m.xmm[2], pack([0xFFFE, 0x8001], 2))

    def test_psubd_and_psubq_lane_sizes(self):
        # lane0: 3 - 5 wraps to 0xFFFFFFFE; lane1: 2 - 1 = 1
        m = run(x86_115, PSUBD, {1: pack([5, 1], 4), 2: pack([3, 2], 4)})
        self.assertEqual(m.xmm[2], pack([0xFFFFFFFE, 1], 4))
        m = run(x86_115, PSUBQ, {1: pack([7], 8), 2: pack([5], 8)})
        self.assertEqual(m.xmm[2], pack([2 ** 64 - 2], 8))


if __name__ == "__main__":
    unittest.main()
