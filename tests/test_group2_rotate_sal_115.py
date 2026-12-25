#!/usr/bin/env python3
"""Group-2 rotate/sal forms (rol/ror/rcl/rcr/sal) in both evaluators (#115).

The shared evaluator only models shl/shr/sar and refuses rotate kinds
outright. order_host_checks only overrode rol, so ror/rcl/rcr/sal hit that
refusal; rmp_vec_writers overrode rol/ror but blanked every flag (CF is
defined, ZF/SF/PF are preserved) and likewise refused rcl/rcr/sal.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HOST = load("order_host_checks_115")
VEC = load("rmp_vec_writers_115")


def machine(cls, flags):
    m = object.__new__(cls)
    m.flags = list(flags)
    m.pc = 0
    return m


MACHINES = (HOST.Machine, VEC.RMachine)
# flags order: [CF, ZF, SF, OF, PF]
PRESET = [False, True, False, False, True]


class Group2Rotates(unittest.TestCase):
    def check(self, kind, value, count, bits, flags, want_res, want_flags):
        for cls in MACHINES:
            m = machine(cls, flags)
            self.assertEqual(m.shift(kind, value, count, bits), want_res, cls)
            self.assertEqual(m.flags, want_flags, cls)

    def test_rol_ror(self):
        # rol8 0x81,1 -> 0x03, CF=1, OF=MSB^CF=1; ZF/SF/PF preserved
        self.check(0, 0x81, 1, 8, PRESET, 0x03, [True, True, False, True, True])
        # ror8 0x81,1 -> 0xC0, CF=MSB=1, OF=MSB^bit6=0
        self.check(1, 0x81, 1, 8, PRESET, 0xC0, [True, True, False, False, True])
        # ror64 1,1 -> top bit set, CF=1
        self.check(1, 1, 1, 64, PRESET, 1 << 63, [True, True, False, True, True])
        # rol16 count 17 (masked 17, effective 1): 0x8001 -> 0x0003, CF=1, OF undefined
        self.check(0, 0x8001, 17, 16, PRESET, 0x0003, [True, True, False, None, True])

    def test_rcl_rcr(self):
        # rcl8 0x80,1 with CF=1 -> 0x01, CF=1, OF=MSB^CF=1
        self.check(2, 0x80, 1, 8, [True, True, False, False, True], 0x01,
                   [True, True, False, True, True])
        # rcr8 0x01,1 with CF=1 -> 0x80, CF=1, OF=MSB^bit6=1
        self.check(3, 0x01, 1, 8, [True, True, False, False, True], 0x80,
                   [True, True, False, True, True])
        # rcl period is bits+1: 9 rotations of 0x00 with CF=1 restore CF=1, value 0
        self.check(2, 0x00, 9, 8, [True, True, False, False, True], 0x00,
                   [True, True, False, None, True])
        # unknown CF in: result unknown, CF/OF unknown, ZF/SF/PF preserved
        self.check(2, 0x80, 1, 8, [None, True, False, False, True], None,
                   [None, True, False, None, True])

    def test_sal_and_zero_count(self):
        # sal8 0xC0,1 -> 0x80, CF=1, ZF=0, SF=1, OF=MSB^CF=0, PF=0 (0x80 odd parity)
        self.check(6, 0xC0, 1, 8, PRESET, 0x80, [True, False, True, False, False])
        # masked count 0 (32 at 32-bit): value and flags untouched
        self.check(6, 0x12345678, 32, 32, PRESET, 0x12345678, PRESET)
        self.check(1, 0x81, 0, 8, PRESET, 0x81, PRESET)

    def test_shl_still_shared(self):
        # kind 4 still delegates to the shared evaluator
        self.check(4, 0x81, 1, 8, PRESET, 0x02, [True, False, False, True, False])


if __name__ == "__main__":
    unittest.main()
