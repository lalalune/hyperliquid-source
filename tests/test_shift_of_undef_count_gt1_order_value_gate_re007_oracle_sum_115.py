import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}_115.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gate = load("order_value_gate")
oracle = load("re007_oracle_sum")
OF_CODES = (0, 1, 12, 13, 14, 15)


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def gate_machine(self):
        m = gate.Machine.__new__(gate.Machine)
        m.flags = [False, False, False, True, True]
        return m

    def test_a_shl_shr(self):
        for kind in (4, 5):  # shl, shr
            m = self.gate_machine()
            m.shift(gate.const(0x4000_0000_0000_0001), kind, 2, 64)
            self.assertIsNone(m.flags[3])
            for cc in OF_CODES:
                self.assertIsNone(m.condition(cc))
            m = self.gate_machine()
            m.shift(gate.const(0x4000_0000_0000_0001), kind, 65, 64)  # masked to 1
            self.assertIsNotNone(m.flags[3])
            for cc in OF_CODES:
                self.assertIsInstance(m.condition(cc), bool)
            m = self.gate_machine()
            before = list(m.flags)
            m.shift(gate.const(0x1234), kind, 64, 64)  # masked to 0
            self.assertEqual(m.flags, before)

    def oracle_machine(self):
        m = oracle.Machine.__new__(oracle.Machine)
        m.regs = [0] * 16
        m.cf = m.zf = m.sf = m.pf = False
        m.of = True
        return m

    def oracle_step(self, m, op, count):
        m.regs[0] = 0x4000_0000_0000_0001
        row = oracle.Insn(0, 1, op, a=("r", 0), b=("i", count), width=8)
        m.step(row)

    def test_b_rotate_shift(self):
        for op in ("rol", "ror", "shl", "shr", "sar"):
            m = self.oracle_machine()
            self.oracle_step(m, op, 2)
            self.assertIsNone(m.of, op)
            for cc in OF_CODES:
                with self.assertRaises(oracle.Halt):
                    m.condition(cc)
            m = self.oracle_machine()
            self.oracle_step(m, op, 65)  # masked to 1: OF defined
            self.assertIsInstance(m.of, bool, op)
            for cc in OF_CODES:
                self.assertIsInstance(m.condition(cc), bool)
            m = self.oracle_machine()
            self.oracle_step(m, op, 64)  # masked to 0: flags preserved
            self.assertIs(m.of, True, op)


if __name__ == "__main__":
    unittest.main()
