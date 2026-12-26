import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_band_gates_115 as band  # noqa: E402
import order_price_shape_115 as shape  # noqa: E402

VA = 0x1000
MODULES = (shape, band)


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(self.bytes_at(va, n), "little")

    def bytes_at(self, va, n):
        return bytes(self.data.get(va + i, 0) for i in range(n))

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, dst, src, rax=0x2000):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[mod.RAX] = rax
    emu.xmm = [0] * 16
    emu.xmm[row.a[1]] = dst
    if row.b[0] == "x":
        emu.xmm[row.b[1]] = src
    emu.memory = Memory()
    emu.memory.write(rax, 16, src)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


def lanes(values):
    return int.from_bytes(bytes(values), "little")


class Gf2p8mulbTests(unittest.TestCase):
    def test_decode_gf2p8mulb_and_siblings(self):
        for mod in MODULES:
            # gf2p8mulb %xmm1, %xmm0 / gf2p8mulb (%rax), %xmm2
            row = decode(mod, bytes.fromhex("660f38cfc1"))
            self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                             ("gf2p8mulb", ("x", 0), ("x", 1), 16, 5))
            row = decode(mod, bytes.fromhex("660f38cf10"))
            self.assertEqual((row.op, row.a, row.size),
                             ("gf2p8mulb", ("x", 2), 5))
            self.assertEqual(row.b[0], "m")
            # REX.R/REX.B reach xmm8-xmm15 on both sides.
            row = decode(mod, bytes.fromhex("664d0f38cfc1"))
            self.assertEqual((row.a, row.b), (("x", 8), ("x", 9)))
            # The 66 prefix is mandatory: F2/F3/no prefix are not GFNI.
            for code in ("f20f38cfc1", "f30f38cfc1", "0f38cfc1"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            self.assertEqual(decode(mod, bytes.fromhex("660f57c1")).op,
                             "xorps")

    def test_gf2p8mulb_known_products(self):
        for mod in MODULES:
            # FIPS-197 examples: {57}*{83}={c1} and {57}*{13}={fe};
            # xtime({80})={1b}, xtime({ff})={e5}; *{01} is identity
            # and *{00} annihilates, independently per byte lane.
            dst = lanes([0x57, 0x57, 0x80, 0xFF, 0xA5, 0x3C] + [0x77] * 10)
            src = lanes([0x83, 0x13, 0x02, 0x02, 0x01, 0x00] + [0x01] * 10)
            emu, _ = run(mod, bytes.fromhex("660f38cfc1"), dst, src)
            want = lanes([0xC1, 0xFE, 0x1B, 0xE5, 0xA5, 0x00] + [0x77] * 10)
            self.assertEqual(emu.xmm[0], want)
            self.assertEqual(emu.xmm[1], src)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf)

    def test_gf2p8mulb_memory_source(self):
        for mod in MODULES:
            dst = lanes([0x02] * 16)
            src = lanes([0x80, 0x40, 0x01, 0x00] + [0xFF] * 12)
            emu, _ = run(mod, bytes.fromhex("660f38cf10"), dst, src)
            want = lanes([0x1B, 0x80, 0x02, 0x00] + [0xE5] * 12)
            self.assertEqual(emu.xmm[2], want)
            self.assertEqual(emu.memory.read(0x2000, 16), src)


if __name__ == "__main__":
    unittest.main()
