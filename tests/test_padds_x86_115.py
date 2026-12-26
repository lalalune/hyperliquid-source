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


PADDSB = [0x66, 0x0F, 0xEC, 0xD1]
PADDSW = [0x66, 0x0F, 0xED, 0xD1]
PADDUSB = [0x66, 0x0F, 0xDC, 0xD1]
PADDUSW = [0x66, 0x0F, 0xDD, 0xD1]


class PaddsTests(unittest.TestCase):
    def test_decode_all_four(self):
        for raw, op in ((PADDSB, "paddsb"), (PADDSW, "paddsw"),
                        (PADDUSB, "paddusb"), (PADDUSW, "paddusw")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xEC, 0xC1])

    def test_paddsb_saturates_signed_bytes(self):
        m = run(x86_115, PADDSB, {1: pack([0x01, 0xFF, 0x02, 0x02], 1),
                                  2: pack([0x7F, 0x80, 0xFF, 0x01], 1)})
        self.assertEqual(m.xmm[2], pack([0x7F, 0x80, 0x01, 0x03], 1))

    def test_paddsw_saturates_signed_words(self):
        m = run(x86_115, PADDSW, {1: pack([1, 0xFFFF, 0x4000], 2),
                                  2: pack([0x7FFF, 0x8000, 0xC000], 2)})
        self.assertEqual(m.xmm[2], pack([0x7FFF, 0x8000, 0], 2))

    def test_paddusb_saturates_unsigned_bytes(self):
        m = run(x86_115, PADDUSB, {1: pack([2, 0x20], 1), 2: pack([0xFF, 0x10], 1)})
        self.assertEqual(m.xmm[2], pack([0xFF, 0x30], 1))

    def test_paddusw_saturates_unsigned_words(self):
        m = run(x86_115, PADDUSW, {1: pack([1, 2], 2), 2: pack([0xFFFF, 3], 2)})
        self.assertEqual(m.xmm[2], pack([0xFFFF, 5], 2))


if __name__ == "__main__":
    unittest.main()
