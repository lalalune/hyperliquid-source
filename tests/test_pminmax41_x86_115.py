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


PMINSB = [0x66, 0x0F, 0x38, 0x38, 0xD1]
PMINSD = [0x66, 0x0F, 0x38, 0x39, 0xD1]
PMINUW = [0x66, 0x0F, 0x38, 0x3A, 0xD1]
PMINUD = [0x66, 0x0F, 0x38, 0x3B, 0xD1]
PMAXSB = [0x66, 0x0F, 0x38, 0x3C, 0xD1]
PMAXSD = [0x66, 0x0F, 0x38, 0x3D, 0xD1]
PMAXUW = [0x66, 0x0F, 0x38, 0x3E, 0xD1]
PMAXUD = [0x66, 0x0F, 0x38, 0x3F, 0xD1]


class Pminmax41Tests(unittest.TestCase):
    def test_decode_all_eight(self):
        for raw, op in ((PMINSB, "pminsb"), (PMINSD, "pminsd"), (PMINUW, "pminuw"),
                        (PMINUD, "pminud"), (PMAXSB, "pmaxsb"), (PMAXSD, "pmaxsd"),
                        (PMAXUW, "pmaxuw"), (PMAXUD, "pmaxud")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x38, 0xC1])

    def test_pminsb_is_signed_bytes(self):
        m = run(x86_115, PMINSB, {1: pack([0x80, 0x10], 1), 2: pack([0x7F, 0x20], 1)})
        self.assertEqual(m.xmm[2].to_bytes(16, "little")[:2], bytes([0x80, 0x10]))

    def test_pmaxsb_is_signed_bytes(self):
        m = run(x86_115, PMAXSB, {1: pack([0x80, 0x10], 1), 2: pack([0x7F, 0x20], 1)})
        self.assertEqual(m.xmm[2].to_bytes(16, "little")[:2], bytes([0x7F, 0x20]))

    def test_pminuw_is_unsigned_words(self):
        m = run(x86_115, PMINUW, {1: pack([0xFFFF, 1], 2), 2: pack([1, 0xFFFF], 2)})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, pack([1, 1], 2))

    def test_pminud_is_unsigned_dwords(self):
        m = run(x86_115, PMINUD, {1: pack([0xFFFFFFFF, 2], 4), 2: pack([1, 0xFFFFFFFF], 4)})
        self.assertEqual(m.xmm[2], pack([1, 2], 4))

    def test_pmaxsd_is_signed_dwords(self):
        m = run(x86_115, PMAXSD, {1: pack([0x80000000, 5], 4), 2: pack([1, 0xFFFFFFFE], 4)})
        self.assertEqual(m.xmm[2], pack([1, 5], 4))


if __name__ == "__main__":
    unittest.main()
