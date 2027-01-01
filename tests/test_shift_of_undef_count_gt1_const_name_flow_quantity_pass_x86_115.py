import importlib
import pathlib
import sys
import unittest
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    return importlib.import_module(name)


def row(op, count):
    return SimpleNamespace(op=op, width=8, a=("r", 0), b=("i", count),
                           next=0, target=0, cc=0, va=0)


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def check(self, module, ops):
        for op in ops:
            machine = module.Machine(None)
            machine.regs[0] = 0x8000000000000001
            machine.of = True
            machine.step(row(op, 2))
            self.assertIsNone(machine.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(module.Halt, msg=(op, code)):
                    machine.condition(code)
            # count 1 defines OF; masked 65 -> 1 also defines it
            for count in (1, 65):
                machine = module.Machine(None)
                machine.regs[0] = 0x8000000000000001
                machine.step(row(op, count))
                self.assertIsNotNone(machine.of, (op, count))
            # count 0 / masked 64 -> 0 leaves OF untouched
            for count in (0, 64):
                machine = module.Machine(None)
                machine.regs[0] = 0x8000000000000001
                machine.of = True
                machine.step(row(op, count))
                self.assertIs(machine.of, True, (op, count))

    def test_first_tool(self):
        self.check(load("const_name_flow_115"), ('rol', 'ror', 'rcl', 'rcr', 'shl', 'shr', 'sar'))

    def test_second_tool(self):
        self.check(load("quantity_pass_x86_115"), ('rol', 'ror', 'rcl', 'rcr', 'shl', 'shr', 'sar'))


if __name__ == "__main__":
    unittest.main()
