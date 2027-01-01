#!/usr/bin/env python3
"""OF is undefined after a rotate/shift with masked count > 1 (Intel SDM).

Both evaluators must poison OF to None for count > 1 (rol/ror/rcl/rcr/shl in node115_consensus_timeout_flow, rol/ror/shl in prune_user_states (rcl/rcr are not modelled there)) and
halt when an OF-reading raw condition code (0/1/12/13/14/15, table index
code >> 1) reads it, instead of consuming a stale/definite OF. Count 1
(including masked 65 -> 1) still defines OF; count 0 (masked 64 -> 0)
leaves flags untouched.
"""

import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
FILES = {"node115_consensus_timeout_flow": "node115_consensus_timeout_flow.py", "prune_user_states": "prune_user_states_115.py"}


def load(name):
    path = ROOT / "tools" / FILES[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def run_op(self, module, op, count, of=True):
        class FakeImage:
            def relative(self):
                return {}

        try:
            machine = module.Machine(None)
        except AttributeError:
            machine = module.Machine(FakeImage())
        machine.of = of
        machine.cf = False
        machine.regs[0] = 0x8000000000000001
        machine.step(module.Insn(0, 1, op, a=("r", 0), b=("i", count), width=8))
        return machine

    def check(self, module, op):
        machine = self.run_op(module, op, 2)
        self.assertIsNone(machine.of)
        for code in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(module.Halt):
                machine.condition(code)
        self.assertIsNotNone(self.run_op(module, op, 1).of)
        self.assertIsNotNone(self.run_op(module, op, 65).of)
        self.assertTrue(self.run_op(module, op, 0).of)
        self.assertTrue(self.run_op(module, op, 64).of)

    def test_first_tool(self):
        module = load("node115_consensus_timeout_flow")
        self.check(module, "rol")
        self.check(module, "ror")
        self.check(module, "shl")

    def test_second_tool(self):
        module = load("prune_user_states")
        self.check(module, "rol")
        self.check(module, "ror")
        self.check(module, "rcl")
        self.check(module, "rcr")
        self.check(module, "shl")


if __name__ == "__main__":
    unittest.main()
