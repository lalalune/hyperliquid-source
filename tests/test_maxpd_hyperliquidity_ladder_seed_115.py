#!/usr/bin/env python3
"""MAXPD (66 0F 5F) in two #115 hyperliquidity tools.

Both interpreters decode and execute the scalar sibling MAXSD
(F2 0F 5F), but the packed-double MAXPD was refused as a
mandatory-prefix form (ladder) or fell through to "instruction
(15, 95) ... is not modelled" (seed).  Per Intel SDM each lane
keeps the destination only when it is strictly greater than the
source lane, so a NaN on either side or equal zeroes take the
source lane, exactly as the existing MAXSD arm behaves.  The
no-prefix MAXPS form (0F 5F) stays unmodelled.
"""
import importlib.util
import math
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hyperliquidity_ladder_115"),
           load("hyperliquidity_seed_115")]


class Image:
    """Minimal stand-in: code at 0x1000, then RET."""

    def __init__(self, code):
        self.data = code + b"\xc3" + b"\x90" * 64
        self.text_va, self.text_off = 0x1000, 0
        self.text_size = len(self.data)
        self.cache = {}

    def fetch(self, va):
        if va not in self.cache:
            self.cache[va] = cpu.decode(self.data, va - 0x1000, va)
        return self.cache[va]

    def read_only(self, va):
        return None


def run(module, code, a=(2.0, 9.0), b=(5.0, 8.0)):
    machine = module.Machine(Image(code))
    machine.xmm[0] = struct.pack("<dd", *a)
    machine.xmm[1] = None if b is None else struct.pack("<dd", *b)
    machine.xmm[8] = struct.pack("<dd", *a)
    machine.set_reg(3, 0x2000)  # rbx, 16-byte aligned
    if b is not None:
        for i, value in enumerate(b):
            machine.store(
                0x2000 + 8 * i, 8,
                struct.unpack("<Q", struct.pack("<d", value))[0])
    machine.set_reg(4, 0x3000)  # rsp
    machine.store(0x3000, 8, cpu.RETURN_MARK)
    try:
        machine.run(0x1000)
    except cpu.Done:
        pass
    return machine


def lanes(machine, reg=0):
    return struct.unpack("<dd", machine.xmm[reg])


MAXPD = bytes.fromhex("660f5fc1")        # maxpd xmm0, xmm1
MAXSD = bytes.fromhex("f20f5fc1")        # maxsd xmm0, xmm1


class MaxpdTest(unittest.TestCase):
    def test_sibling_maxsd_still_works(self):
        for module in MODULES:
            self.assertEqual(lanes(run(module, MAXSD)), (5.0, 9.0))

    def test_per_lane_maximum(self):
        for module in MODULES:
            self.assertEqual(lanes(run(module, MAXPD)), (5.0, 9.0))
            self.assertEqual(
                lanes(run(module, MAXPD, (-1.5, 7.0), (-2.5, 7.5))),
                (-1.5, 7.5))
            self.assertEqual(
                lanes(run(module, MAXPD,
                          (math.inf, -math.inf), (1.0, 2.0))),
                (math.inf, 2.0))

    def test_nan_and_signed_zero_take_source_lane(self):
        for module in MODULES:
            result = lanes(run(module, MAXPD,
                               (math.nan, 1.0), (3.0, math.nan)))
            self.assertEqual(result[0], 3.0)
            self.assertTrue(math.isnan(result[1]))
            result = run(module, MAXPD,
                         (-0.0, 0.0), (0.0, -0.0)).xmm[0]
            self.assertEqual(
                struct.unpack("<QQ", result),
                (0x0000000000000000, 0x8000000000000000))

    def test_memory_rex_and_unknown_forms(self):
        for module in MODULES:
            # maxpd xmm0, [rbx]
            self.assertEqual(
                lanes(run(module, bytes.fromhex("660f5f03"))),
                (5.0, 9.0))
            # maxpd xmm8, xmm1 (REX.R)
            self.assertEqual(
                lanes(run(module, bytes.fromhex("66440f5fc1")), 8),
                (5.0, 9.0))
            # unknown source register -> unknown destination
            self.assertIsNone(run(module, MAXPD, b=None).xmm[0])

    def test_neighbour_forms_stay_unmodelled(self):
        for module in MODULES:
            # maxps xmm0, xmm1 (no 66 prefix)
            with self.assertRaises(cpu.ToolError):
                run(module, bytes.fromhex("0f5fc1"))
            # lock maxpd xmm0, xmm1 (#UD)
            with self.assertRaises(cpu.ToolError):
                run(module, bytes.fromhex("f0660f5fc1"))
            # unaligned m128 source faults like the other packed forms
            with self.assertRaises(cpu.ToolError):
                run(module, bytes.fromhex("660f5f43f8"))  # [rbx-8]


if __name__ == "__main__":
    unittest.main()
