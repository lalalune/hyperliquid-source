import math
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_blake2f_compress115 as blake2f  # noqa: E402
import evm_keccak_ripemd_115 as keccak  # noqa: E402

VA = 0x1000
MODULES = (keccak, blake2f)


def f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def lanes(*values):
    return sum(f32(v) << (32 * i) for i, v in enumerate(values))


class RcpRsqrtTests(unittest.TestCase):
    """RCPPS/RSQRTPS (0F 53/52), RCPSS/RSQRTSS (F3 0F 53/52).

    Both tools decoded the SQRTPS/SQRTSS siblings (0F 51,
    F3 0F 51) but the reciprocal forms fell through as
    undecodable. Encoding verified with gcc/objdump
    (0f 53 c8; 0f 52 c8; f3 0f 53 c8; f3 0f 52 c8;
    0f 53 48 08). Results are the exact reciprocal rounded
    to single precision, inside the architectural maximum
    relative error of 1.5 * 2**-12.
    """

    def run_both(self, code, xmm0=0, mem=None):
        out = []
        for mod in MODULES:
            blob = bytes.fromhex(code).ljust(16, b"\x90")
            row = mod.decode(lambda va, n, blob=blob: blob[:n], VA)
            emu = mod.Machine(types.SimpleNamespace(relative=lambda: {}))
            emu.xmm[0] = xmm0
            emu.xmm[1] = (1 << 128) - 1
            emu.regs[0] = mod.HEAP_BASE
            if mem is not None:
                emu.memory.put_bytes(mod.HEAP_BASE, mem)
            emu.cf = emu.zf = True
            emu.step(row)
            out.append((emu, row))
        return out

    def test_rcpps_packed(self):
        for emu, row in self.run_both("0f53c8", lanes(1.0, 2.0, 4.0, -0.5)):
            self.assertEqual(row.op, "rcpps")
            self.assertEqual(emu.xmm[1], lanes(1.0, 0.5, 0.25, -2.0))
            self.assertTrue(emu.cf and emu.zf)

    def test_rsqrtps_packed_specials(self):
        src = lanes(4.0, 0.0, -1.0, math.inf)
        for emu, row in self.run_both("0f52c8", src):
            self.assertEqual(row.op, "rsqrtps")
            self.assertEqual(emu.xmm[1] & 0xFFFFFFFF, f32(0.5))
            self.assertEqual((emu.xmm[1] >> 32) & 0xFFFFFFFF, 0x7F800000)
            self.assertEqual((emu.xmm[1] >> 64) & 0xFFFFFFFF, 0xFFC00000)
            self.assertEqual((emu.xmm[1] >> 96) & 0xFFFFFFFF, 0)

    def test_scalar_preserves_upper(self):
        for code, want in (("f30f53c8", 0.25), ("f30f52c8", 0.5)):
            for emu, row in self.run_both(code, lanes(4.0, 9.0, 9.0, 9.0)):
                self.assertEqual(emu.xmm[1] & 0xFFFFFFFF, f32(want))
                self.assertEqual(emu.xmm[1] >> 32, (1 << 96) - 1)

    def test_memory_source_and_snan(self):
        mem = struct.pack("<4f", 8.0, 1.0, 1.0, 1.0)
        for emu, row in self.run_both("0f534800", mem=mem):
            self.assertEqual(emu.xmm[1] & 0xFFFFFFFF, f32(0.125))
        for emu, row in self.run_both("f30f53c8", 0x7F800001):
            self.assertEqual(emu.xmm[1] & 0xFFFFFFFF, 0x7FC00001)

    def test_unassigned_prefixes_stay_undecodable(self):
        for code in ("660f53c8", "f20f52c8", "660f52c8", "f20f53c8"):
            for mod in MODULES:
                blob = bytes.fromhex(code).ljust(16, b"\x90")
                with self.assertRaises(mod.EvidenceError):
                    mod.decode(lambda va, n, blob=blob: blob[:n], VA)

    def test_sqrt_sibling_intact(self):
        for emu, row in self.run_both("0f51c8", lanes(4.0, 9.0, 16.0, 1.0)):
            self.assertEqual(row.op, "sqrtps")
            self.assertEqual(emu.xmm[1], lanes(2.0, 3.0, 4.0, 1.0))


if __name__ == "__main__":
    unittest.main()
