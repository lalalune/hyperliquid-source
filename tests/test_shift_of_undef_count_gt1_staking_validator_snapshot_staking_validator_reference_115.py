"""OF is undefined after a rotate/shift whose masked count is > 1 (Intel SDM).

Both tools modelled the count-1 OF definition but left a definite/stale OF
for count > 1, and condition() had no OF guard, so an OF-reading condition
(raw codes 0/1/12/13/14/15, table index code >> 1) would silently consume it.
The fix poisons OF to None for masked count > 1 and halts in condition().
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def check(self, module, ops):
        for op in ops:
            # Masked count 2: OF undefined -> poisoned, OF-reading
            # conditions halt, other conditions still evaluate.
            machine = module.Machine(None)
            machine.regs[0] = 0x8000000000000001
            machine.of = True
            machine.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", 2), width=8))
            self.assertIsNone(machine.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(module.Halt, msg=(op, code)):
                    machine.condition(code)
            self.assertIn(machine.condition(4), (True, False), op)
            # pushf packs OF, so it must halt cleanly too instead of
            # crashing on int(None).
            with self.assertRaises(module.Halt, msg=(op, "pushf")):
                machine.step(module.Insn(0x1003, 1, "pushf", width=8))
            # Count 1 and masked 65 -> 1: OF defined (a bool, not None).
            for count in (1, 65):
                machine = module.Machine(None)
                machine.regs[0] = 0x8000000000000001
                machine.of = True
                machine.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", count), width=8))
                self.assertIsInstance(machine.of, bool, (op, count))
            # Count 0 and masked 64 -> 0: flags untouched.
            for count in (0, 64):
                machine = module.Machine(None)
                machine.regs[0] = 0x8000000000000001
                machine.of = True
                machine.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", count), width=8))
                self.assertIs(machine.of, True, (op, count))

    def test_first_tool(self):
        self.check(load('staking_validator_snapshot115'), ('rol', 'ror', 'shl', 'shr', 'sar'))

    def test_second_tool(self):
        self.check(load('staking_validator_reference115'), ('rol', 'ror', 'shl', 'shr', 'sar'))


if __name__ == "__main__":
    unittest.main()
