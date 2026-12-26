import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_bn254_precompiles_115 as bn254  # noqa: E402
import evm_arith_opcodes_115 as arith  # noqa: E402

VA = 0x1000
MEM = 0x7d0000000000


def f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def lanes(*values):
    return sum((v & 0xffffffff) << (32 * i) for i, v in enumerate(values))


class Image:
    def __init__(self, blob):
        self.blob = blob.ljust(16, b"\x90")
        self.relative = {}

    def code(self, va, n):
        return self.blob[:n]

    def section_of(self, at):
        return (None,)

    def read(self, at, size):
        raise AssertionError("unexpected image read")


class Cvt0f5bTests(unittest.TestCase):
    """CVTDQ2PS (0F 5B), CVTPS2DQ (66 0F 5B), CVTTPS2DQ (F3 0F 5B).

    Both tools rejected the whole 0F 5B family as an unsupported
    opcode. Encoding verified with gcc/objdump (0f 5b c8;
    66 0f 5b c8; f3 0f 5b c8; f3 0f 5b 08). CVTPS2DQ rounds to
    nearest even (MXCSR default), CVTTPS2DQ truncates; NaN,
    infinities and out-of-range lanes give 0x80000000.
    """

    def run_both(self, code, xmm0=0, mem=None):
        out = []
        blob = bytes.fromhex(code)
        for mod, machine in ((bn254, bn254.TraceMachine),
                             (arith, arith.XMachine)):
            row = mod.decode(blob.ljust(16, b"\x90"), VA)
            emu = machine(Image(blob))
            emu.xmm[0] = xmm0
            emu.xmm[1] = (1 << 128) - 1
            if mem is not None:
                emu.add_region(MEM, 0x1000, mem.to_bytes(16, "little"))
                emu.regs[0] = MEM
            nxt = emu.step(VA)
            out.append((emu, row, nxt))
        return out

    def test_cvtdq2ps(self):
        src = lanes(1, -2, 16777217, -2147483648)
        for emu, row, nxt in self.run_both("0f5bc8", src):
            self.assertEqual(row["op"], 0x0f5b)
            self.assertEqual(nxt, VA + 3)
            self.assertEqual(emu.xmm[1], lanes(
                f32(1.0), f32(-2.0), f32(16777216.0), f32(-2147483648.0)))

    def test_cvtps2dq_rounds_nearest_even(self):
        src = lanes(f32(0.5), f32(1.5), f32(2.5), f32(-1.5))
        for emu, row, nxt in self.run_both("660f5bc8", src):
            self.assertEqual(nxt, VA + 4)
            self.assertEqual(emu.xmm[1], lanes(0, 2, 2, -2))

    def test_cvttps2dq_truncates(self):
        src = lanes(f32(1.9), f32(-1.9), f32(2147483520.0), f32(-2147483648.0))
        for emu, row, nxt in self.run_both("f30f5bc8", src):
            self.assertEqual(nxt, VA + 4)
            self.assertEqual(emu.xmm[1], lanes(1, -1, 2147483520, -2147483648))

    def test_invalid_lanes_indefinite(self):
        src = lanes(0x7fc00000, f32(float("inf")), f32(2147483648.0),
                    f32(-2147483904.0))
        for code in ("660f5bc8", "f30f5bc8"):
            for emu, row, nxt in self.run_both(code, src):
                self.assertEqual(emu.xmm[1], lanes(*([0x80000000] * 4)))

    def test_memory_source(self):
        src = lanes(f32(3.7), f32(-3.7), f32(0.0), f32(-0.0))
        for emu, row, nxt in self.run_both("f30f5b08", mem=src):
            self.assertEqual(emu.xmm[1], lanes(3, -3, 0, 0))

    def test_f2_prefix_rejected(self):
        for mod in (bn254, arith):
            with self.assertRaises(Exception):
                mod.decode(bytes.fromhex("f20f5bc8").ljust(16, b"\x90"), VA)


if __name__ == "__main__":
    unittest.main()
