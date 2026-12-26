#!/usr/bin/env python3
"""Regression tests: 66h branch forms in two node #115 tools.

action_timed_router_115 and action_wire_nonce_admission_115 already
decode the near-branch forms (jcc rel8/rel32, call/jmp rel32, jmp
rel8, ret, indirect call/jmp), but silently ignored a 66h
operand-size prefix on them. With 66h (and no REX.W, which overrides
it) these are 16-bit branches: the target RIP is truncated to 16
bits and call/ret move a 2-byte return address, none of which these
interpreters model -- decoding them as the 64-bit forms fabricates a
target and a stack width the bytes do not have. Sibling
bole_index_writer_115 and action_wire_vote_weight_writer_115 already
refuse these forms; the unprefixed and REX.W forms stay 64-bit.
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


MODULES = [load("action_timed_router_115"),
           load("action_wire_nonce_admission_115")]

BRANCH_66 = [
    "667405",        # 66 je rel8
    "660f8405000000",  # 66 je rel32
    "66e805000000",  # 66 call rel32
    "66e905000000",  # 66 jmp rel32
    "66eb05",        # 66 jmp rel8
    "66c3",          # 66 ret (retw)
    "66ffd0",        # 66 call rax
    "66ffe0",        # 66 jmp rax
]


def decode(mod, hexcode):
    code = bytes.fromhex(hexcode).ljust(16, b"\x90")
    return mod.decode(lambda va, n: code[:n], 0x1000)


class Branch66(unittest.TestCase):
    def test_66_branch_forms_are_refused(self):
        for mod in MODULES:
            for hexcode in BRANCH_66:
                with self.subTest(mod=mod.__name__, code=hexcode):
                    with self.assertRaises(mod.EvidenceError):
                        decode(mod, hexcode)

    def test_unprefixed_and_rexw_stay_64_bit(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                self.assertEqual(decode(mod, "7405").op, "jcc")
                self.assertEqual(decode(mod, "0f8405000000").op, "jcc")
                self.assertEqual(decode(mod, "e805000000").op, "call")
                self.assertEqual(decode(mod, "e905000000").op, "jmp")
                self.assertEqual(decode(mod, "eb05").op, "jmp")
                self.assertEqual(decode(mod, "c3").op, "ret")
                self.assertEqual(decode(mod, "ffd0").op, "calli")
                self.assertEqual(decode(mod, "ffe0").op, "jmpi")
                # REX.W overrides 66h back to the 64-bit form.
                self.assertEqual(decode(mod, "6648c3").op, "ret")
                self.assertEqual(decode(mod, "6648ffd0").op, "calli")


if __name__ == "__main__":
    unittest.main()
