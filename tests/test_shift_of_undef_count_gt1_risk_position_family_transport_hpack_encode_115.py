"""OF is undefined after a rotate/shift whose masked count is > 1 (Intel SDM).

Both tools modelled the count-1 OF definition but left a definite/stale OF
for count > 1, and condition() had no OF guard, so an OF-reading condition
(raw codes 0/1/12/13/14/15) would silently consume it. The fix poisons OF
to None for masked count > 1 and halts on OF-reading conditions, and on pushf, which packs OF.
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
    def test_risk_position_family(self):
        module = load('risk_position_family115')
        for op in ('rol', 'ror', 'shl', 'shr', 'sar'):
            machine = module.Machine(None)
            machine.regs[0] = 0x8000000000000001
            machine.of = True
            machine.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", 2), width=8))
            self.assertIsNone(machine.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(module.Halt, msg=(op, code)):
                    machine.condition(code)
            self.assertIn(machine.condition(4), (True, False), op)
            with self.assertRaises(module.Halt, msg=(op, "pushf")):
                machine.step(module.Insn(0x1000, 1, "pushf", width=8))
            for count in (1, 65):
                machine = module.Machine(None)
                machine.regs[0] = 0x8000000000000001
                machine.of = True
                machine.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", count), width=8))
                self.assertIsInstance(machine.of, bool, (op, count))
            for count in (0, 64):
                machine = module.Machine(None)
                machine.regs[0] = 0x8000000000000001
                machine.of = True
                machine.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", count), width=8))
                self.assertIs(machine.of, True, (op, count))

    def test_transport_hpack_encode(self):
        module = load('transport_hpack_encode_115')
        for op in ('rol', 'ror', 'shl', 'shr', 'sar'):
            machine = module.Machine(None)
            machine.regs[0] = 0x8000000000000001
            machine.of = True
            machine.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", 2), width=8))
            self.assertIsNone(machine.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(module.Halt, msg=(op, code)):
                    machine.condition(code)
            self.assertIn(machine.condition(4), (True, False), op)
            with self.assertRaises(module.Halt, msg=(op, "pushf")):
                machine.step(module.Insn(0x1000, 1, "pushf", width=8))
            for count in (1, 65):
                machine = module.Machine(None)
                machine.regs[0] = 0x8000000000000001
                machine.of = True
                machine.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", count), width=8))
                self.assertIsInstance(machine.of, bool, (op, count))
            for count in (0, 64):
                machine = module.Machine(None)
                machine.regs[0] = 0x8000000000000001
                machine.of = True
                machine.step(module.Insn(0x1000, 3, op, ("r", 0), ("i", count), width=8))
                self.assertIs(machine.of, True, (op, count))


if __name__ == "__main__":
    unittest.main()
