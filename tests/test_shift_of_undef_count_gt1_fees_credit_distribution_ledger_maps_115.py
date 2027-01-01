"""OF is defined only for masked rotate/shift count 1; count > 1 must poison OF
to None and OF-reading conditions (raw codes 0/1/12/13/14/15, i.e. o/no/l/ge/le/g)
must halt instead of consuming a definite/stale OF."""
import importlib.util
import pathlib
import sys
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent.parent / "tools"
sys.path.insert(0, str(TOOLS))


def load(module):
    spec = importlib.util.spec_from_file_location(module, TOOLS / (module + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_op(mod, op, count):
    insns = [mod.Insn(0x1000, 1, op, (("r", 0, 64), ("i", count)), 64, b""),
             mod.Insn(0x1001, 1, "ret", (), 64, b"")]
    machine = mod.Machine(None, insns)
    machine.regs[0] = 0x8000000000000001
    machine.regs[4] = 0x700000000000
    machine.of = True
    machine.run(0x1000)
    return machine


class ShiftOfUndefCountGt1Tests(unittest.TestCase):

    def test_fees_credit_distribution(self):
        mod = load("fees_credit_distribution_115")
        for op in ('shl', 'shr', 'sar'):
            machine = run_op(mod, op, 2)
            self.assertIsNone(machine.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Unmodelled, msg=(op, code)):
                    machine.cond(mod.CC[code])
            machine = run_op(mod, op, 65)  # masked 65 -> 1 defines OF
            self.assertIsInstance(machine.of, bool, op)
            machine = run_op(mod, op, 64)  # masked 64 -> 0 preserves OF
            self.assertIs(machine.of, True, op)
            machine = run_op(mod, op, 0)
            self.assertIs(machine.of, True, op)

    def test_ledger_maps(self):
        mod = load("ledger_maps_115")
        for op in ('rol', 'shl', 'shr', 'sar'):
            machine = run_op(mod, op, 2)
            self.assertIsNone(machine.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Unmodelled, msg=(op, code)):
                    machine.cond(mod.CC[code])
            machine = run_op(mod, op, 65)  # masked 65 -> 1 defines OF
            self.assertIsInstance(machine.of, bool, op)
            machine = run_op(mod, op, 64)  # masked 64 -> 0 preserves OF
            self.assertIs(machine.of, True, op)
            machine = run_op(mod, op, 0)
            self.assertIs(machine.of, True, op)

if __name__ == "__main__":
    unittest.main()
