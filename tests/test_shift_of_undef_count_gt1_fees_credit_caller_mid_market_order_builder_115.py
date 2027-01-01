import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name, _attrs in (("elf_index", {"sections": lambda blob: []}),
                      ("fde_extents", {"eh_frame_records": lambda blob: []}),
                      ("x86_115", {"fdiv": lambda *a: None, "sse_arith": lambda *a: None}),
                      ("token_decimal_scaling_115", {})):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        for _k, _v in _attrs.items():
            setattr(_mod, _k, _v)
        sys.modules[_name] = _mod


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def check(self, module, ops):
        for op in ops:
            machine = module.Machine(None)
            machine.regs[0] = 0x8000000000000001
            machine.of = True
            machine.step(module.Insn(0, 3, op, ("r", 0), ("i", 2), width=8))
            self.assertIsNone(machine.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(module.Halt, msg=(op, code)):
                    machine.condition(code)
            # Count 1 still defines OF; masked 65 -> 1 defines it too.
            for count in (1, 65):
                machine = module.Machine(None)
                machine.regs[0] = 0x4000000000000000
                machine.of = None
                machine.step(module.Insn(0, 3, op, ("r", 0), ("i", count), width=8))
                self.assertIsInstance(machine.of, bool, (op, count))
                machine.condition(0)
            # Count 0 / masked 64 -> 0 leaves flags untouched.
            for count in (0, 64):
                machine = module.Machine(None)
                machine.regs[0] = 0x8000000000000001
                machine.of = True
                machine.step(module.Insn(0, 3, op, ("r", 0), ("i", count), width=8))
                self.assertIs(machine.of, True, (op, count))

    def test_first_tool(self):
        self.check(load('fees_credit_caller_115'), ('rol', 'ror', 'shl', 'shr', 'sar'))

    def test_second_tool(self):
        self.check(load('mid_market_order_builder_115'), ('rol', 'ror', 'rcl', 'rcr', 'shl', 'shr', 'sar'))


if __name__ == "__main__":
    unittest.main()
