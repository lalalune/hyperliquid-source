import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def check(self, module, op):
        def run(count):
            machine = module.Machine(None)
            machine.regs[module.RAX] = 0x8000000000000001
            machine.of = True
            machine.step(module.Insn(0, 3, op, a=("r", module.RAX), b=("i", count), width=8))
            return machine

        machine = run(2)
        self.assertIsNone(machine.of)
        for code in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(module.Halt):
                machine.condition(code)
        self.assertIsInstance(run(1).of, bool)
        self.assertIsInstance(run(65).of, bool)
        self.assertIs(run(0).of, True)
        self.assertIs(run(64).of, True)

    def test_first_tool(self):
        module = load("const_name_flow_115")
        for op in ("rol", "ror", "rcl", "rcr", "shl"):
            self.check(module, op)

    def test_second_tool(self):
        module = load("order_band_gates_115")
        for op in ("rol", "ror", "rcl", "rcr", "shl"):
            self.check(module, op)


if __name__ == "__main__":
    unittest.main()
