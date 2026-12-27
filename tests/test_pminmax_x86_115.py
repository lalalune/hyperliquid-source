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


PMINUB = [0x66, 0x0F, 0xDA, 0xD1]
PMAXUB = [0x66, 0x0F, 0xDE, 0xD1]
PMINSW = [0x66, 0x0F, 0xEA, 0xD1]
PMAXSW = [0x66, 0x0F, 0xEE, 0xD1]


class PminmaxTests(unittest.TestCase):
    def test_decode_all_four(self):
        for raw, op in ((PMINUB, "pminub"), (PMAXUB, "pmaxub"),
                        (PMINSW, "pminsw"), (PMAXSW, "pmaxsw")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xDA, 0xC1])

    def test_pminub_and_pmaxub_compare_unsigned_bytes(self):
        src = pack([0x80, 0x10, 0xFF, 0x00], 1)
        dest = pack([0x7F, 0x20, 0x01, 0xFF], 1)
        m = run(x86_115, PMINUB, {1: src, 2: dest})
        self.assertEqual(m.xmm[2].to_bytes(16, "little")[:4], bytes([0x7F, 0x10, 0x01, 0x00]))
        m = run(x86_115, PMAXUB, {1: src, 2: dest})
        self.assertEqual(m.xmm[2].to_bytes(16, "little")[:4], bytes([0x80, 0x20, 0xFF, 0xFF]))

    def test_pminsw_and_pmaxsw_compare_signed_words(self):
        src = pack([0x8000, 0x7FFF], 2)       # -32768, 32767
        dest = pack([0x0001, 0xFFFF], 2)      # 1, -1
        m = run(x86_115, PMINSW, {1: src, 2: dest})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, pack([0x8000, 0xFFFF], 2))
        m = run(x86_115, PMAXSW, {1: src, 2: dest})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, pack([0x0001, 0x7FFF], 2))


if __name__ == "__main__":
    unittest.main()
