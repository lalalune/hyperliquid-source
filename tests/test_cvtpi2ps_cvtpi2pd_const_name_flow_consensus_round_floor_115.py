import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import const_name_flow_115 as const  # noqa: E402
import consensus_round_floor_115 as consensus  # noqa: E402

VA = 0x1000
MODULES = (const, consensus)
UPPER = 0xDEADBEEFCAFEBABE


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, xmm2=0, mem64=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0x1111] * 16
    emu.regs[2] = 0x2000
    emu.xmm = [UPPER << 64 | 0x1234] * 16
    emu.xmm[2] = xmm2
    emu.memory = Memory()
    if mem64 is not None:
        emu.memory.write(0x2000, 8, mem64)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


def pair(lo, hi):
    return (lo & 0xFFFFFFFF) | (hi & 0xFFFFFFFF) << 32


def f32(value):
    return struct.unpack("<I", struct.pack("<f", float(value)))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", float(value)))[0]


class CvtpiTests(unittest.TestCase):
    def test_decode_and_sibling(self):
        for mod in MODULES:
            # cvtpi2ps xmm1, mm2 (0F 2A); cvtpi2pd xmm1, mm2 (66 0F 2A)
            row = decode(mod, bytes.fromhex("0f2aca"))
            self.assertEqual((row.op, row.width, row.size, row.a, row.b),
                             ("cvtpi2ps", 8, 3, ("x", 1), ("x", 2)))
            row = decode(mod, bytes.fromhex("660f2aca"))
            self.assertEqual((row.op, row.width, row.size),
                             ("cvtpi2pd", 8, 4))
            # memory source and REX.R destination
            row = decode(mod, bytes.fromhex("0f2a02"))
            self.assertEqual((row.op, row.a), ("cvtpi2ps", ("x", 0)))
            self.assertEqual(row.b[0], "m")
            row = decode(mod, bytes.fromhex("66440f2aca"))
            self.assertEqual((row.op, row.size, row.a),
                             ("cvtpi2pd", 5, ("x", 9)))
            # F2 sibling cvtsi2sd unchanged; F3 form stays unmodelled
            row = decode(mod, bytes.fromhex("f20f2aca"))
            self.assertEqual(row.op, "cvtsi2sd")
            with self.assertRaises(mod.EvidenceError):
                decode(mod, bytes.fromhex("f30f2aca"))

    def test_execute_ps_keeps_upper(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0f2aca"),
                         xmm2=pair(1, -2) | UPPER << 64)
            self.assertEqual(emu.xmm[1],
                             UPPER << 64 | f32(-2) << 32 | f32(1))
            self.assertEqual(emu.xmm[2], pair(1, -2) | UPPER << 64)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of)
            # float32 rounding: 2**24 + 1 rounds to 2**24
            emu, _ = run(mod, bytes.fromhex("0f2aca"),
                         xmm2=pair(16777217, -2147483648))
            self.assertEqual(emu.xmm[1] & 0xFFFFFFFF, f32(16777216))
            self.assertEqual(emu.xmm[1] >> 96, UPPER >> 32)

    def test_execute_pd_full_and_memory(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f2aca"),
                         xmm2=pair(16777217, -2147483648))
            self.assertEqual(emu.xmm[1],
                             f64(-2147483648) << 64 | f64(16777217))
            # memory source: cvtpi2ps xmm0, [rdx] with lanes (-3, 7)
            emu, _ = run(mod, bytes.fromhex("0f2a02"),
                         mem64=pair(-3, 7))
            self.assertEqual(emu.xmm[0],
                             UPPER << 64 | f32(7) << 32 | f32(-3))
            self.assertEqual(emu.memory.read(0x2000, 8), pair(-3, 7))
            # self-source: cvtpi2pd xmm2, mm2 reads before writing
            emu, _ = run(mod, bytes.fromhex("660f2ad2"),
                         xmm2=pair(5, -6))
            self.assertEqual(emu.xmm[2], f64(-6) << 64 | f64(5))


if __name__ == "__main__":
    unittest.main()
