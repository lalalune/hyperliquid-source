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


PMOVSXBW = [0x66, 0x0F, 0x38, 0x20, 0xD1]
PMOVSXBD = [0x66, 0x0F, 0x38, 0x21, 0xD1]
PMOVSXBQ = [0x66, 0x0F, 0x38, 0x22, 0xD1]
PMOVSXWD = [0x66, 0x0F, 0x38, 0x23, 0xD1]
PMOVSXWQ = [0x66, 0x0F, 0x38, 0x24, 0xD1]
PMOVSXDQ = [0x66, 0x0F, 0x38, 0x25, 0xD1]
PMOVZXBW = [0x66, 0x0F, 0x38, 0x30, 0xD1]
PMOVZXBD = [0x66, 0x0F, 0x38, 0x31, 0xD1]
PMOVZXBQ = [0x66, 0x0F, 0x38, 0x32, 0xD1]
PMOVZXWD = [0x66, 0x0F, 0x38, 0x33, 0xD1]
PMOVZXWQ = [0x66, 0x0F, 0x38, 0x34, 0xD1]
PMOVZXDQ = [0x66, 0x0F, 0x38, 0x35, 0xD1]


class PmovxTests(unittest.TestCase):
    def test_decode_all_twelve(self):
        for raw, op in ((PMOVSXBW, "pmovsxbw"), (PMOVSXBD, "pmovsxbd"), (PMOVSXBQ, "pmovsxbq"),
                        (PMOVSXWD, "pmovsxwd"), (PMOVSXWQ, "pmovsxwq"), (PMOVSXDQ, "pmovsxdq"),
                        (PMOVZXBW, "pmovzxbw"), (PMOVZXBD, "pmovzxbd"), (PMOVZXBQ, "pmovzxbq"),
                        (PMOVZXWD, "pmovzxwd"), (PMOVZXWQ, "pmovzxwq"), (PMOVZXDQ, "pmovzxdq")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x20, 0xC1])

    def test_pmovsxbw_sign_extends_eight_bytes(self):
        m = run(x86_115, PMOVSXBW, {1: 0xFF80})
        self.assertEqual(m.xmm[2], pack([0xFF80, 0xFFFF, 0, 0, 0, 0, 0, 0], 2))

    def test_pmovzxbw_zero_extends(self):
        m = run(x86_115, PMOVZXBW, {1: 0xFF80})
        self.assertEqual(m.xmm[2], pack([0x80, 0xFF, 0, 0, 0, 0, 0, 0], 2) if False else pack([0x80, 0xFF, 0, 0, 0, 0, 0, 0], 2))

    def test_pmovsxdq_widens_two_dwords(self):
        m = run(x86_115, PMOVSXDQ, {1: pack([0xFFFFFFFF, 7], 4)})
        self.assertEqual(m.xmm[2], pack([0xFFFFFFFFFFFFFFFF, 7], 8))

    def test_pmovsxbq_widens_two_bytes(self):
        m = run(x86_115, PMOVSXBQ, {1: 0x80FE})
        self.assertEqual(m.xmm[2], pack([0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFF80], 8))


if __name__ == "__main__":
    unittest.main()
