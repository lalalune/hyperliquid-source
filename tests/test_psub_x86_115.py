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


PSUBB = [0x66, 0x0F, 0xF8, 0xD1]
PSUBW = [0x66, 0x0F, 0xF9, 0xD1]
PSUBD = [0x66, 0x0F, 0xFA, 0xD1]


class PsubTests(unittest.TestCase):
    def test_decode_all_three(self):
        for raw, op in ((PSUBB, "psubb"), (PSUBW, "psubw"), (PSUBD, "psubd")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xF8, 0xC1])

    def test_psubb_wraps_per_byte(self):
        m = run(x86_115, PSUBB, {1: pack([3, 1, 20], 1), 2: pack([5, 0, 10], 1)})
        self.assertEqual(m.xmm[2], pack([2, 0xFF, 0xF6], 1))

    def test_psubw_wraps_per_word(self):
        m = run(x86_115, PSUBW, {1: pack([2, 5], 2), 2: pack([1, 2], 2)})
        self.assertEqual(m.xmm[2], pack([0xFFFF, 0xFFFD], 2))

    def test_psubd_wraps_per_dword(self):
        m = run(x86_115, PSUBD, {1: pack([2, 0x10], 4), 2: pack([1, 0x20], 4)})
        self.assertEqual(m.xmm[2], pack([0xFFFFFFFF, 0x10], 4))


if __name__ == "__main__":
    unittest.main()
