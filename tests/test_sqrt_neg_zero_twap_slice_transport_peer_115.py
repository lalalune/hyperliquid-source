#!/usr/bin/env python3
"""SQRTSD/SQRTSS/SQRTPD/SQRTPS of -0 in node #115 emulators.

twap_slice_115 and transport_peer_json_115 already decode the whole
0F 51 sqrt family, but their sqrt_lane helper computed
``value ** 0.5`` in Python, where ``(-0.0) ** 0.5`` is ``+0.0``.
IEEE 754 / Intel SDM: the square root of -0 is -0 (the sign of a
zero result copies the operand), so every -0 lane came back +0.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_peer_json_115 as peer_mod  # noqa: E402
import twap_slice_115 as slice_mod  # noqa: E402

ENTRY = 0x1000
MODULES = (slice_mod, peer_mod)
NEG_ZERO_D = 0x8000000000000000
NEG_ZERO_S = 0x80000000


def decode(mod, raw):
    code = bytes(raw) + b"\x90" * 16
    return mod.decode(lambda va, n: code[va - ENTRY:va - ENTRY + n], ENTRY)


def run(mod, raw, src):
    machine = mod.Machine(object())
    machine.xmm[0] = 0xDEADBEEF << 64
    machine.xmm[1] = src
    machine.step(decode(mod, raw))
    return machine.xmm[0]


class SqrtNegZeroTest(unittest.TestCase):
    def test_sqrtsd_neg_zero_keeps_sign_and_upper(self):
        for mod in MODULES:
            self.assertEqual(
                run(mod, [0xF2, 0x0F, 0x51, 0xC1], NEG_ZERO_D),
                (0xDEADBEEF << 64) | NEG_ZERO_D)

    def test_sqrtss_neg_zero_keeps_sign_and_rest(self):
        for mod in MODULES:
            self.assertEqual(
                run(mod, [0xF3, 0x0F, 0x51, 0xC1], NEG_ZERO_S),
                (0xDEADBEEF << 64) | NEG_ZERO_S)

    def test_sqrtpd_neg_zero_lanes(self):
        for mod in MODULES:
            self.assertEqual(
                run(mod, [0x66, 0x0F, 0x51, 0xC1],
                    NEG_ZERO_D | (NEG_ZERO_D << 64)),
                NEG_ZERO_D | (NEG_ZERO_D << 64))

    def test_sqrtps_neg_zero_lanes(self):
        for mod in MODULES:
            src = sum(NEG_ZERO_S << (32 * i) for i in range(4))
            self.assertEqual(run(mod, [0x0F, 0x51, 0xC1], src), src)

    def test_controls(self):
        for mod in MODULES:
            # +0 stays +0, sqrt(4) = 2, sqrt(-1) = indefinite QNaN.
            self.assertEqual(run(mod, [0xF2, 0x0F, 0x51, 0xC1], 0)
                             & ((1 << 64) - 1), 0)
            self.assertEqual(
                run(mod, [0xF2, 0x0F, 0x51, 0xC1], 0x4010000000000000)
                & ((1 << 64) - 1), 0x4000000000000000)
            self.assertEqual(
                run(mod, [0xF2, 0x0F, 0x51, 0xC1], 0xBFF0000000000000)
                & ((1 << 64) - 1), 0xFFF8000000000000)
            self.assertEqual(
                run(mod, [0xF3, 0x0F, 0x51, 0xC1], 0xBF800000)
                & 0xFFFFFFFF, 0xFFC00000)


if __name__ == "__main__":
    unittest.main()
