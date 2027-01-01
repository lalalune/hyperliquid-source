import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

def load(name):
    path = ROOT / "tools" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def run_op(self, module, op, count, of=True):
        machine = module.Machine(None)
        machine.regs[module.RAX] = 0x8000000000000001
        machine.of = of
        row = module.Insn(0, 1, op, ("r", module.RAX), ("i", count), width=8)
        machine.step(row)
        return machine

    def check(self, module, ops):
        for op in ops:
            machine = self.run_op(module, op, 2)
            self.assertIsNone(machine.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(module.Halt, msg=(op, code)):
                    machine.condition(code)
            for count in (1, 65):
                machine = self.run_op(module, op, count)
                self.assertIsInstance(machine.of, bool, (op, count))
            for count in (0, 64):
                machine = self.run_op(module, op, count, of=True)
                self.assertIs(machine.of, True, (op, count))

    def test_first_tool(self):
        self.check(load('action_timed_router_115'), ('rol', 'ror', 'shl', 'shr', 'sar'))

    def test_second_tool(self):
        self.check(load('hl_quantities_deploy_dispatch_115'), ('rol', 'ror', 'shl', 'shr', 'sar'))

if __name__ == "__main__":
    unittest.main()
