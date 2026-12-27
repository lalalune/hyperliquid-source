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


PSIGNB = [0x66, 0x0F, 0x38, 0x08, 0xD1]
PSIGNW = [0x66, 0x0F, 0x38, 0x09, 0xD1]
PSIGND = [0x66, 0x0F, 0x38, 0x0A, 0xD1]


class PsignTests(unittest.TestCase):
    def test_decode_all_three(self):
        for raw, op in ((PSIGNB, "psignb"), (PSIGNW, "psignw"), (PSIGND, "psignd")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x08, 0xC1])

    def test_psignb_negates_keeps_or_zeroes_per_byte(self):
        m = run(x86_115, PSIGNB, {1: pack([2, 0xFF, 0, 0x7F], 1),
                                  2: pack([5, 5, 5, 0x80], 1)})
        self.assertEqual(m.xmm[2].to_bytes(16, "little")[:4], bytes([5, 0xFB, 0, 0x80]))

    def test_psignw_uses_word_signs(self):
        m = run(x86_115, PSIGNW, {1: pack([1, 0xFFFF], 2), 2: pack([7, 7], 2)})
        self.assertEqual(m.xmm[2] & 0xFFFFFFFF, pack([7, 0xFFF9], 2))

    def test_psignd_uses_dword_signs(self):
        m = run(x86_115, PSIGND, {1: pack([0x80000000, 0xFFFFFFFB], 4), 2: pack([9, 0], 4)})
        self.assertEqual(m.xmm[2], pack([0xFFFFFFF7, 0], 4))


if __name__ == "__main__":
    unittest.main()
