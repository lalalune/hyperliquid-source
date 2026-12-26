import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_price_gate_115 as price  # noqa: E402
import quantity_pass_x86_115 as quantity  # noqa: E402

VA = 0x1000
MODULES = (price, quantity)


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


class Gf2p8affineqbTests(unittest.TestCase):
    def test_decode_gf2p8affineqb_and_siblings(self):
        for mod in MODULES:
            # gf2p8affineqb $0x63, %xmm2, %xmm1 / gf2p8affineqb $0x63, (%rax), %xmm1
            row = decode(mod, bytes.fromhex("660f3aceca63"))
            self.assertEqual((row.op, row.a, row.b, row.width, row.size, row.target),
                             ("gf2p8affineqb", ("x", 1), ("x", 2), 16, 6, 0x63))
            row = decode(mod, bytes.fromhex("660f3ace0863"))
            self.assertEqual((row.op, row.a, row.size, row.target),
                             ("gf2p8affineqb", ("x", 1), 6, 0x63))
            self.assertEqual(row.b[0], "m")
            # REX.R/REX.B reach xmm8-xmm15 on both sides.
            row = decode(mod, bytes.fromhex("664d0f3aceca00"))
            self.assertEqual((row.a, row.b), (("x", 9), ("x", 10)))
            # The 66 prefix is mandatory: F2/F3/no prefix are not GFNI.
            for code in ("f20f3aceca63", "f30f3aceca63", "0f3aceca63"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            self.assertEqual(decode(mod, bytes.fromhex("0f57c9")).op, "xorps")

    def test_gf2p8affineqb_native_vector(self):
        for mod in MODULES:
            # Lane vector captured from native _mm_gf2p8affine_epi64_epi8
            # on a GFNI host: each dest byte is affine-transformed by
            # the 8x8 bit matrix in the matching source qword.
            dst = lanes([0x8F, 0xC7, 0xE3, 0xF1, 0xF8, 0x7C, 0x3E, 0x1F,
                         0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80])
            src = lanes([0x13, 0x83, 0x57, 0x80, 0x01, 0xFF, 0x00, 0x53] * 2)
            emu, _ = run(mod, bytes.fromhex("660f3aceca63"), dst, src)
            want = lanes(list(bytes.fromhex(
                "1f3e1e5eb7c707ee8e864767c6674637")))
            self.assertEqual(emu.xmm[1], want)
            self.assertEqual(emu.xmm[2], src)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf)

    def test_gf2p8affineqb_identity_zero_and_memory(self):
        for mod in MODULES:
            data = lanes([0x00, 0xFF, 0xA5, 0x3C] + [0x77] * 12)
            identity = lanes([0x80, 0x40, 0x20, 0x10,
                              0x08, 0x04, 0x02, 0x01] * 2)
            emu, _ = run(mod, bytes.fromhex("660f3aceca63"), data, identity)
            self.assertEqual(emu.xmm[1], data ^ lanes([0x63] * 16))
            # A zero source matrix leaves only the imm8 constant per
            # lane; here the matrix comes from memory.
            emu, _ = run(mod, bytes.fromhex("660f3ace08a5"), data, 0)
            self.assertEqual(emu.xmm[1], lanes([0xA5] * 16))
            self.assertEqual(emu.memory.read(0x2000, 16), 0)


if __name__ == "__main__":
    unittest.main()
