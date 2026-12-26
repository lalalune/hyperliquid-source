import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import fees_credit_caller_115 as caller  # noqa: E402
import fees_credit_distribution_115 as dist  # noqa: E402

VA = 0x1000


def f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def f64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def pack32(a, b):
    return (a & 0xFFFFFFFF) | (b & 0xFFFFFFFF) << 32


class Cvt2piTests(unittest.TestCase):
    """CVTTPS2PI/CVTPS2PI (0F 2C/2D), CVTTPD2PI/CVTPD2PI (66 0F 2C/2D).

    Both tools decoded the scalar sibling CVTTSD2SI (F2 0F 2C)
    but the packed MMX forms fell through as undecodable.
    Encoding verified with gcc/objdump (0f 2c c8; 0f 2d 48 08;
    66 0f 2c c8; 66 0f 2d 48 10). The MM destination is modelled
    in the low half of the xmm slot with the upper half zeroed.
    """

    def run_caller(self, code, xmm0=0, mem=None):
        blob = bytes.fromhex(code).ljust(16, b"\x90")
        row = caller.decode(lambda va, n: blob[:n], VA)
        emu = caller.Machine(None)
        emu.xmm[0] = xmm0
        emu.xmm[1] = (1 << 128) - 1
        emu.regs[0] = caller.HEAP_BASE
        if mem is not None:
            emu.memory.put_bytes(caller.HEAP_BASE, mem)
        emu.cf = emu.zf = True
        emu.step(row)
        return emu, row

    def run_dist(self, code, xmm0=(0, 0), mem=None):
        blob = bytes.fromhex(code).ljust(16, b"\x90")
        ins = dist.decode_one(blob, 0, VA)
        emu = dist.Machine(None, [ins])
        emu.xmm[0] = list(xmm0)
        emu.xmm[1] = [(1 << 64) - 1, (1 << 64) - 1]
        if mem is not None:
            arena = emu.arena(64)
            emu.regs[0] = arena.base
            arena.mem[:len(mem)] = mem
            arena.valid[:len(mem)] = b'\1' * len(mem)
        emu.cf = emu.zf = True
        emu.do_sse(ins)
        return emu, ins

    def check_both(self, code, op, size, ps_lanes=None, pd_lanes=None, mem=None):
        if ps_lanes is not None:
            src_c = f32(ps_lanes[0]) | f32(ps_lanes[1]) << 32
            src_d = (src_c, 0xDEAD)
        else:
            src_c = f64(pd_lanes[0]) | f64(pd_lanes[1]) << 64
            src_d = (f64(pd_lanes[0]), f64(pd_lanes[1]))
        emu, row = self.run_caller(code, xmm0=src_c, mem=mem)
        self.assertEqual((row.op, row.size), (op, size))
        result_c = emu.xmm[1]
        self.assertTrue(emu.cf and emu.zf)
        emu, ins = self.run_dist(code, xmm0=src_d, mem=mem)
        self.assertEqual((ins.op, ins.size), (op, size))
        self.assertEqual(emu.xmm[1][1], 0)
        self.assertTrue(emu.cf and emu.zf)
        self.assertEqual(result_c, emu.xmm[1][0])
        return result_c

    def test_truncating_ps(self):
        got = self.check_both("0f2cc8", "cvttps2pi", 3, ps_lanes=(2.9, -2.9))
        self.assertEqual(got, pack32(2, -2))

    def test_rounding_ps_ties_to_even(self):
        got = self.check_both("0f2dc8", "cvtps2pi", 3, ps_lanes=(2.5, 3.5))
        self.assertEqual(got, pack32(2, 4))

    def test_pd_forms(self):
        got = self.check_both("660f2cc8", "cvttpd2pi", 4, pd_lanes=(-1.9, 7.1))
        self.assertEqual(got, pack32(-1, 7))
        got = self.check_both("660f2dc8", "cvtpd2pi", 4, pd_lanes=(-2.5, -3.5))
        self.assertEqual(got, pack32(-2, -4))

    def test_indefinite_lanes(self):
        got = self.check_both("0f2cc8", "cvttps2pi", 3,
                              ps_lanes=(float("nan"), 3e9))
        self.assertEqual(got, pack32(0x80000000, 0x80000000))
        got = self.check_both("660f2dc8", "cvtpd2pi", 4,
                              pd_lanes=(float("inf"), -2147483648.5))
        self.assertEqual(got, pack32(0x80000000, -2147483648))

    def test_memory_source(self):
        mem = struct.pack("<ff", 1.9, -4.9)
        got = self.check_both("0f2c08", "cvttps2pi", 3,
                              ps_lanes=(0.0, 0.0), mem=mem)
        self.assertEqual(got, pack32(1, -4))
        mem = struct.pack("<dd", 9.6, -9.4)
        got = self.check_both("660f2d08", "cvtpd2pi", 4,
                              pd_lanes=(0.0, 0.0), mem=mem)
        self.assertEqual(got, pack32(10, -9))

    def test_scalar_sibling_still_decodes(self):
        for code in ("f20f2cc8",):
            blob = bytes.fromhex(code).ljust(16, b"\x90")
            self.assertEqual(caller.decode(lambda va, n: blob[:n], VA).op,
                             "cvttsd2si")
            self.assertEqual(dist.decode_one(blob, 0, VA).op, "cvttsd2si")


if __name__ == "__main__":
    unittest.main()
