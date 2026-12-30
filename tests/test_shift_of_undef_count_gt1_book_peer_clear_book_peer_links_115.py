#!/usr/bin/env python3
"""OF is undefined after a shift/rotate with masked count > 1 (Intel SDM).

Both evaluators must poison OF to None on a multi-bit shift/rotate and
halt on an OF-reading condition, while count-1 OF definitions and
count-0 flag preservation stay unchanged.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CLEAR = load("book_peer_clear_115")
LINKS = load("book_peer_links_115")
MODS = (CLEAR, LINKS)


def machine(mod, value=0x4000000000000000, of=True):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.regs[0] = value
    m.regs[3] = 0x8000000000000000
    m.cf = m.zf = m.sf = m.pf = False
    m.of = of
    m.af = False
    return m


def row(op, count=None, target=None):
    return types.SimpleNamespace(
        op=op, a=("r", 0), b=("i", count) if count is not None else ("r", 3),
        width=8, cc=None, target=target, va=0x1000, next=0x1004)


class ShiftOfUndefTest(unittest.TestCase):
    def test_multi_bit_shift_poisons_of(self):
        for mod in MODS:
            for op in ("shl", "shr", "sar"):
                m = machine(mod)
                m.step(row(op, count=3))
                self.assertIsNone(m.of, (mod.__name__, op))
                with self.assertRaises(mod.Halt):
                    m.condition(0)  # jo
                with self.assertRaises(mod.Halt):
                    m.condition(12)  # jl

    def test_multi_bit_rotate_poisons_of_clear(self):
        for op in ("rol", "ror"):
            m = machine(CLEAR)
            m.step(row(op, count=3))
            self.assertIsNone(m.of, op)
            with self.assertRaises(CLEAR.Halt):
                m.condition(1)  # jno

    def test_multi_bit_shld_shrd_poisons_of(self):
        for mod in MODS:
            for op in ("shld", "shrd"):
                m = machine(mod)
                m.step(row(op, target=3))
                self.assertIsNone(m.of, (mod.__name__, op))
                with self.assertRaises(mod.Halt):
                    m.condition(14)  # jle

    def test_count_one_and_zero_of_unchanged(self):
        for mod in MODS:
            m = machine(mod, value=0x4000000000000000, of=False)
            m.step(row("shl", count=1))
            self.assertIs(m.of, True, mod.__name__)  # sign(result) != CF
            m = machine(mod, value=0x8000000000000000, of=False)
            m.step(row("shr", count=1))
            self.assertIs(m.of, True, mod.__name__)  # original MSB
            m = machine(mod, value=0x8000000000000000, of=True)
            m.step(row("sar", count=1))
            self.assertIs(m.of, False, mod.__name__)
            m = machine(mod, of=True)
            m.step(row("shl", count=0))
            self.assertIs(m.of, True, mod.__name__)  # count 0 preserves flags
            self.assertTrue(m.condition(0))

    def test_cmp_restores_defined_of(self):
        for mod in MODS:
            m = machine(mod)
            m.step(row("shl", count=3))
            self.assertIsNone(m.of, mod.__name__)
            m.add_sub(5, 3, 0, 8, True)  # cmp 5, 3
            self.assertIs(m.of, False, mod.__name__)
            self.assertFalse(m.condition(0))


if __name__ == "__main__":
    unittest.main()
