#!/usr/bin/env python3
"""Regression tests: F2/F3 prefix order in the funding tools (#115).

funding_rate115 and funding_premium115 already decode the F2
(double-precision) and F3 (single-precision) forms of the scalar SSE
opcodes 0F 10/51/58/5A, but tracked the two prefixes as independent
booleans. F2 and F3 are one prefix group, so only the last one is
effective: F2 F3 0F 10 is MOVSS and F3 F2 0F 10 is MOVSD. The old
decoder read every F2+F3 combination as the same form (MOVSD/ADDSD/
CVTSS2SD/SQRTSD) regardless of order.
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


MODULES = [load("funding_rate115"), load("funding_premium115")]

# opcode byte -> (F3 form, F2 form)
FORMS = {
    0x10: ("movss", "movsd"),
    0x51: ("sqrtss", "sqrtsd"),
    0x58: ("addss", "addsd"),
    0x5A: ("cvtss2sd", "cvtsd2ss"),
}


def decode(mod, hexcode):
    code = bytes.fromhex(hexcode).ljust(16, b"\0")
    return mod.decode(lambda va, n: code[:n], 0x1000)


class F2F3PrefixOrder(unittest.TestCase):
    def test_last_prefix_wins(self):
        for mod in MODULES:
            for opcode, (f3_form, f2_form) in FORMS.items():
                with self.subTest(mod=mod.__name__, opcode=hex(opcode)):
                    tail = "0f%02xc1" % opcode  # xmm0, xmm1
                    self.assertEqual(decode(mod, "f3" + tail).op, f3_form)
                    self.assertEqual(decode(mod, "f2" + tail).op, f2_form)
                    self.assertEqual(decode(mod, "f2f3" + tail).op, f3_form)
                    self.assertEqual(decode(mod, "f3f2" + tail).op, f2_form)

    def test_movss_movsd_step_width(self):
        # F2 F3 0F 10 C1 is MOVSS: only the low dword of xmm0 changes.
        # F3 F2 0F 10 C1 is MOVSD: the low qword changes.
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                for hexcode, want in (
                    ("f2f30f10c1", 0xAAAAAAAAAAAAAAAA_BBBBBBBB11111111),
                    ("f3f20f10c1", 0xAAAAAAAAAAAAAAAA_2222222211111111),
                ):
                    machine = mod.Machine(None)
                    machine.xmm[0] = 0xAAAAAAAAAAAAAAAA_BBBBBBBBCCCCCCCC
                    machine.xmm[1] = 0x3333333344444444_2222222211111111
                    machine.step(decode(mod, hexcode))
                    self.assertEqual(machine.xmm[0], want)


if __name__ == "__main__":
    unittest.main()
