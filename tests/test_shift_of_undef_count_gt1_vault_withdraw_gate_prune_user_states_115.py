"""OF is undefined for rotate/shift masked count > 1 (Intel SDM): poison + halt."""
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


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def check(self, module, op):
        def run(count, preset=True):
            machine = module.Machine.__new__(module.Machine)
            machine.regs = [0] * 16
            machine.regs[0] = 0x4000000000000001
            machine.cf = machine.zf = machine.sf = machine.pf = False
            machine.of = preset
            machine.step(module.Insn(0, 1, op, ("r", 0), ("i", count), width=8))
            return machine

        machine = run(2)
        self.assertIsNone(machine.of)
        for code in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(module.Halt):
                machine.condition(code)
        self.assertIsInstance(run(1).of, bool)
        self.assertIsInstance(run(65).of, bool)  # masked 65 -> 1 defines OF
        self.assertIs(run(0).of, True)  # count 0 leaves flags untouched
        self.assertIs(run(64).of, True)  # masked 64 -> 0 leaves flags untouched

    def test_first_tool(self):
        module = load("vault_withdraw_gate_115")
        self.check(module, "rol")
        self.check(module, "shl")
        self.check(module, "rcl")  # rcl/rcr modelled here: same OF poison

    def test_second_tool(self):
        module = load("prune_user_states_115")
        self.check(module, "rol")
        self.check(module, "shl")
        self.check(module, "rcl")  # rcl/rcr modelled here: same OF poison


if __name__ == "__main__":
    unittest.main()
