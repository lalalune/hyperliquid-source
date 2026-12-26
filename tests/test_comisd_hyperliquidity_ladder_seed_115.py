#!/usr/bin/env python3
"""COMISD (66 0F 2F) in two #115 hyperliquidity tools.

Both interpreters decode and execute the sibling UCOMISD
(66 0F 2E), but COMISD fell through to "instruction (15, 47)
... is not modelled".  Per Intel SDM the EFLAGS result of the
two forms is identical (CF/ZF/PF set when unordered, PF=1 iff
unordered, SF/OF cleared); they differ only in that COMISD
signals #I on a QNaN operand where UCOMISD does not, which
neither evaluator models.  The no-prefix COMISS form
(0F 2F) stays unmodelled.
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


def run(module, code, a=2.0, b=3.0):
    machine = module.Machine(Image(code))
    machine.xmm[0] = struct.pack("<dd", a, 9.0)
    machine.xmm[1] = struct.pack("<dd", b, 8.0)
    machine.xmm[8] = struct.pack("<dd", a, 7.0)
    machine.set_reg(3, 0x2000)  # rbx
    machine.store(0x2000, 8,
                  struct.unpack("<Q", struct.pack("<d", b))[0])
    machine.set_reg(4, 0x3000)  # rsp
    machine.store(0x3000, 8, cpu.RETURN_MARK)
    try:
        machine.run(0x1000)
    except cpu.Done:
        pass
    return machine.flags


COMISD = bytes.fromhex("660f2fc1")       # comisd xmm0, xmm1
UCOMISD = bytes.fromhex("660f2ec1")      # ucomisd xmm0, xmm1
LESS = [True, False, False, False, False]
GREATER = [False, False, False, False, False]
EQUAL = [False, True, False, False, False]
UNORDERED = [True, True, False, False, True]


class ComisdTest(unittest.TestCase):
    def test_sibling_ucomisd_still_works(self):
        for module in MODULES:
            self.assertEqual(run(module, UCOMISD), LESS)

    def test_orderings(self):
        for module in MODULES:
            self.assertEqual(run(module, COMISD, 2.0, 3.0), LESS)
            self.assertEqual(run(module, COMISD, 3.0, 2.0), GREATER)
            self.assertEqual(run(module, COMISD, 2.5, 2.5), EQUAL)
            self.assertEqual(run(module, COMISD, -0.0, 0.0), EQUAL)
            self.assertEqual(run(module, COMISD, math.inf, 1.0),
                             GREATER)

    def test_unordered_nan_either_side(self):
        for module in MODULES:
            self.assertEqual(run(module, COMISD, math.nan, 1.0),
                             UNORDERED)
            self.assertEqual(run(module, COMISD, 1.0, math.nan),
                             UNORDERED)

    def test_memory_and_rex_forms(self):
        for module in MODULES:
            # comisd xmm0, [rbx]
            self.assertEqual(
                run(module, bytes.fromhex("660f2f03")), LESS)
            # comisd xmm8, xmm1 (REX.R)
            self.assertEqual(
                run(module, bytes.fromhex("66440f2fc1")), LESS)

    def test_neighbour_forms_stay_unmodelled(self):
        for module in MODULES:
            # comiss xmm0, xmm1 (no 66 prefix)
            with self.assertRaises(cpu.ToolError):
                run(module, bytes.fromhex("0f2fc1"))
            # lock comisd xmm0, xmm1 (#UD)
            with self.assertRaises(cpu.ToolError):
                run(module, bytes.fromhex("f0660f2fc1"))


if __name__ == "__main__":
    unittest.main()
