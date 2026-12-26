"""MAXPD 66 0F 5F in the ledger-maps / ledger-push interpreters (#115)."""
import importlib.util
import math
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def lanes(values):
    return struct.pack("<2d", *values)


def run(mod, code, dest, src, dest_idx=1, src_idx=0):
    ins = mod.decode_one(code, 0, 0x1000)
    assert ins.op == "maxpd", ins.op
    mach = mod.Machine(None, [ins])
    mach.xmm[dest_idx] = [int.from_bytes(dest[:8], "little"),
                          int.from_bytes(dest[8:], "little")]
    mach.xmm[src_idx] = [int.from_bytes(src[:8], "little"),
                         int.from_bytes(src[8:], "little")]
    mach.cf = mach.zf = True
    mach.do_sse(ins)
    assert mach.cf and mach.zf  # EFLAGS untouched
    out = mach.xmm[dest_idx]
    return out[0].to_bytes(8, "little") + out[1].to_bytes(8, "little")


class MaxpdLedgerTest(unittest.TestCase):
    def test_both_interpreters(self):
        for name in ("ledger_maps_115", "ledger_push_115"):
            mod = load(name)
            with self.subTest(tool=name):
                self.assertEqual(
                    run(mod, bytes.fromhex("660f5fc8"),
                        lanes([3.0, 1.0]), lanes([2.0, 4.0])),
                    lanes([3.0, 4.0]))
                # NaN on either side, equal and -0.0 vs +0.0 take the
                # source lane bits exactly.
                nan = float("nan")
                out = run(mod, bytes.fromhex("660f5fc8"),
                          lanes([nan, -0.0]), lanes([1.0, 0.0]))
                got = struct.unpack("<2d", out)
                self.assertEqual(got[0], 1.0)
                self.assertEqual(math.copysign(1.0, got[1]), 1.0)
                out = run(mod, bytes.fromhex("660f5fc8"),
                          lanes([1.0, 0.0]), lanes([nan, -0.0]))
                got = struct.unpack("<2d", out)
                self.assertTrue(math.isnan(got[0]))
                self.assertEqual(math.copysign(1.0, got[1]), -1.0)
                # REX.R dest xmm9, REX.B source xmm8.
                self.assertEqual(
                    run(mod, bytes.fromhex("66440f5fc8"),
                        lanes([9.0, 0.0]), lanes([1.0, 2.0]), dest_idx=9),
                    lanes([9.0, 2.0]))
                self.assertEqual(
                    run(mod, bytes.fromhex("66410f5fc8"),
                        lanes([0.0, 9.0]), lanes([1.0, 2.0]), src_idx=8),
                    lanes([1.0, 9.0]))
                # Aligned m128 source through [rax]; unaligned faults
                # with the destination intact.
                ins = mod.decode_one(bytes.fromhex("660f5f00"), 0, 0x1000)
                mach = mod.Machine(None, [ins])
                arena = mach.arena(64, strict=False)
                mach.regs[0] = arena.base
                arena.mem[:16] = lanes([1.0, 8.0])
                dest = lanes([2.0, 2.0])
                mach.xmm[0] = [int.from_bytes(dest[:8], "little"),
                               int.from_bytes(dest[8:], "little")]
                mach.do_sse(ins)
                out = mach.xmm[0]
                self.assertEqual(
                    out[0].to_bytes(8, "little")
                    + out[1].to_bytes(8, "little"),
                    lanes([2.0, 8.0]))
                mach.regs[0] = arena.base + 4
                before = list(mach.xmm[0])
                with self.assertRaises(mod.Unmodelled):
                    mach.do_sse(ins)
                self.assertEqual(mach.xmm[0], before)
                # Unprefixed MAXPS and F3 MAXSS stay unmodelled; F2 is
                # MAXSD.
                for code in ("0f5fc8", "f30f5fc8"):
                    with self.assertRaises(mod.EvidenceError):
                        mod.decode_one(bytes.fromhex(code), 0, 0x1000)
                self.assertEqual(
                    mod.decode_one(bytes.fromhex("f20f5fc8"), 0, 0x1000).op,
                    "maxsd")


if __name__ == "__main__":
    unittest.main()
