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


import struct

HADDPD = [0x66, 0x0F, 0x7C, 0xD1]
HADDPS = [0xF2, 0x0F, 0x7C, 0xD1]


def d64(*values):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(values))


def f32(*values):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(values))


class HaddTests(unittest.TestCase):
    def test_decode_both(self):
        for raw, op in ((HADDPD, "haddpd"), (HADDPS, "haddps")):
            with self.subTest(op=op):
                ins = dec(x86_115, raw)
                self.assertEqual((ins.op, ins.width), (op, 16))

    def test_haddpd_pairs_dest_then_source(self):
        m = run(x86_115, HADDPD, {1: d64(10.0, 100.0), 2: d64(1.0, 2.0)})
        self.assertEqual(m.xmm[2], d64(3.0, 110.0))

    def test_haddps_pairs_dest_then_source(self):
        m = run(x86_115, HADDPS, {1: f32(10, 100, 1000, 10000), 2: f32(1, 2, 3, 4)})
        self.assertEqual(m.xmm[2], f32(3, 7, 110, 11000))

    def test_plain_0f7c_is_undecodable(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x7C, 0xC1])

    def test_66_0f7c_haddpd_only(self):
        self.assertEqual(dec(x86_115, [0x66, 0x0F, 0x7C, 0xC1]).op, "haddpd")


if __name__ == "__main__":
    unittest.main()
