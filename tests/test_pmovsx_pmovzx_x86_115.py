import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


class FakeMemory:
    def __init__(self, seed=None):
        self.mem = dict(seed or {})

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


def run(mod, raw, xmm, memory=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = list(regs or [0] * 16)
    m.xmm = [0] * 16
    m.memory = memory or FakeMemory()
    m.unsupported_flags = set()
    for index, value in xmm.items():
        m.xmm[index] = value
    m.step(dec(mod, raw))
    return m


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


class PmovTests(unittest.TestCase):
    def test_decode_all_twelve(self):
        widen = ("bw", "bd", "bq", "wd", "wq", "dq")
        for index, suffix in enumerate(widen):
            with self.subTest(suffix=suffix):
                self.assertEqual(dec(x86_115, [0x66, 0x0F, 0x38, 0x20 + index, 0xC1]).op,
                                 "pmovsx" + suffix)
                self.assertEqual(dec(x86_115, [0x66, 0x0F, 0x38, 0x30 + index, 0xC1]).op,
                                 "pmovzx" + suffix)
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x20, 0xC1])

    def test_pmovsxbw_sign_extends_each_byte(self):
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x20, 0xC1],
                {0: 0, 1: pack([0xFF, 0x7F, 0x80, 0x01], 1)})
        self.assertEqual(m.xmm[0], pack([0xFFFF, 0x007F, 0xFF80, 0x0001], 2))

    def test_pmovzxbw_zero_extends_each_byte(self):
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x30, 0xC1],
                {0: 0, 1: pack([0xFF, 0x80], 1)})
        self.assertEqual(m.xmm[0], pack([0x00FF, 0x0080], 2))

    def test_pmovsxbq_uses_only_two_bytes(self):
        # a 16-bit source: 0x00FF (high byte 0x00 is dropped by sign extension
        # of the 0xFF low byte)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x22, 0xC1],
                {0: 0, 1: pack([0xFF, 0x00], 1)})
        self.assertEqual(m.xmm[0], 0xFFFFFFFFFFFFFFFF)

    def test_pmovsxdq_and_pmovzxdq(self):
        value = pack([0x80000000, 1], 4)
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x25, 0xC1], {0: 0, 1: value})
        self.assertEqual(m.xmm[0], 0xFFFFFFFF80000000 | (1 << 64))
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x35, 0xC1], {0: 0, 1: value})
        self.assertEqual(m.xmm[0], 0x80000000 | (1 << 64))

    def test_memory_source_reads_only_the_source_width(self):
        # 66 0F 38 21 PMOVSXBD xmm0, dword [rbx]: four bytes at 0x2000
        memory = FakeMemory({0x2000 + i: b for i, b in enumerate([0xFF, 0x7F, 0x80, 0x01])})
        regs = [0] * 16
        regs[3] = 0x2000
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x21, 0x03], {}, memory, regs)
        self.assertEqual(m.xmm[0], pack([0xFFFFFFFF, 0x7F, 0xFFFFFF80, 1], 4))


if __name__ == "__main__":
    unittest.main()
