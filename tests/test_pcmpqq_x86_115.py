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


PCMPEQQ = [0x66, 0x0F, 0x38, 0x29, 0xD1]
PCMPGTQ = [0x66, 0x0F, 0x38, 0x37, 0xD1]


class PeqqTests(unittest.TestCase):
    def test_decode_both(self):
        for raw, op in ((PCMPEQQ, "pcmpeqq"), (PCMPGTQ, "pcmpgtq")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x29, 0xC1])

    def test_pcmpeqq_marks_equal_qwords(self):
        m = run(x86_115, PCMPEQQ, {1: pack([7, 8], 8), 2: pack([7, 9], 8)})
        self.assertEqual(m.xmm[2], (1 << 64) - 1)

    def test_pcmpgtq_is_signed(self):
        m = run(x86_115, PCMPGTQ, {1: pack([1, 0xFFFFFFFFFFFFFFFF], 8),
                                   2: pack([0xFFFFFFFFFFFFFFFF, 1], 8)})
        # lane 0: -1 > 1 false; lane 1: 1 > -1 true
        self.assertEqual(m.xmm[2], ((1 << 64) - 1) << 64)


if __name__ == "__main__":
    unittest.main()
