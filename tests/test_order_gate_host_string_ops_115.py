#!/usr/bin/env python3
"""MOVS/CMPS/SCAS (A4-A7/AE/AF) in the order-gate-checks and order-host-checks interpreters (#115)."""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if not TOOLS.is_dir():
    TOOLS = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import decimal_scaled_u64 as cpu  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [load("order_gate_checks_115"), load("order_host_checks_115")]
BASE = 0x1000
SRC, DST = 0x8000, 0x9000


class Image:
    def __init__(self, code):
        self.data = code
        self.cache = {}
        self.slots = {}
        self.note_target = None
        self.panic_targets = set()

    def fetch(self, va):
        if va not in self.cache:
            self.cache[va] = cpu.decode(self.data, va - BASE, va)
        return self.cache[va]

    def read_only(self, va):
        return None


def machine(mod, code):
    m = mod.Machine(Image(code), {})
    m.pc = BASE
    m.set_reg(cpu.RSI, SRC)
    m.set_reg(cpu.RDI, DST)
    m.set_reg(cpu.RCX, 0)
    m.set_reg(cpu.RAX, 0)
    return m


class StringOps(unittest.TestCase):
    def both(self, code, setup, check):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod, code)
                setup(m)
                m.step()
                check(m)

    def test_movsb(self):
        self.both(b"\xa4", lambda m: m.store(SRC, 1, 0x5a),
                  lambda m: (self.assertEqual(m.load(DST, 1), 0x5a),
                             self.assertEqual(m.get(cpu.RSI, 64), SRC + 1),
                             self.assertEqual(m.get(cpu.RDI, 64), DST + 1)))

    def test_rep_movsq(self):
        def setup(m):
            m.set_reg(cpu.RCX, 3)
            for i in range(3):
                m.store(SRC + 8 * i, 8, 0x1000 + i)
        def check(m):
            self.assertEqual([m.load(DST + 8 * i, 8) for i in range(3)],
                             [0x1000, 0x1001, 0x1002])
            self.assertEqual(m.get(cpu.RCX, 64), 0)
            self.assertEqual(m.get(cpu.RSI, 64), SRC + 24)
            self.assertEqual(m.get(cpu.RDI, 64), DST + 24)
        self.both(b"\xf3\x48\xa5", setup, check)

    def test_cmpsb_equal_and_below(self):
        def setup(m):
            m.store(SRC, 1, 7)
            m.store(DST, 1, 7)
        self.both(b"\xa6", setup,
                  lambda m: (self.assertTrue(m.flags[1]), self.assertFalse(m.flags[0])))
        def setup2(m):
            m.store(SRC, 1, 3)
            m.store(DST, 1, 9)
        self.both(b"\xa6", setup2,
                  lambda m: (self.assertFalse(m.flags[1]), self.assertTrue(m.flags[0])))

    def test_repe_cmpsb_stops_at_mismatch(self):
        def setup(m):
            m.set_reg(cpu.RCX, 4)
            m.store(SRC, 4, 0x04030201)
            m.store(DST, 4, 0x04090201)
        def check(m):
            self.assertFalse(m.flags[1])
            self.assertEqual(m.get(cpu.RCX, 64), 1)
            self.assertEqual(m.get(cpu.RSI, 64), SRC + 3)
            self.assertEqual(m.get(cpu.RDI, 64), DST + 3)
        self.both(b"\xf3\xa6", setup, check)

    def test_scasw_and_repne_scasb(self):
        def setup(m):
            m.set_reg(cpu.RAX, 0x1234)
            m.store(DST, 2, 0x1234)
        self.both(b"\x66\xaf", setup,
                  lambda m: (self.assertTrue(m.flags[1]),
                             self.assertEqual(m.get(cpu.RDI, 64), DST + 2)))
        def setup2(m):
            m.set_reg(cpu.RAX, 0x63)
            m.set_reg(cpu.RCX, 5)
            m.store(DST, 5, 0x0000636261)
        def check2(m):
            self.assertTrue(m.flags[1])
            self.assertEqual(m.get(cpu.RCX, 64), 2)
            self.assertEqual(m.get(cpu.RDI, 64), DST + 3)
        self.both(b"\xf2\xae", setup2, check2)


if __name__ == "__main__":
    unittest.main()
