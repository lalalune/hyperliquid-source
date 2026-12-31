import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import vault_amount_helper115 as A
import vault_base_conversion115 as B

def machine(mod, value=0x4000000000000000):
    m = mod.Machine(None)
    m.regs[0] = value
    m.regs[2] = 0x8000000000000000
    m.of = True
    return m

def step(mod, m, op, count):
    return m.step(mod.Insn(0, 1, op, ("r", 0), ("i", count), width=8, target=count))

class ShiftOfUndefCountGt1(unittest.TestCase):
    def check_shift(self, mod):
        for op in ("shl", "shr", "sar"):
            m = machine(mod)
            step(mod, m, op, 3)
            self.assertIsNone(m.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt):
                    m.condition(code)
            m.condition(2)  # CF-only condition still readable
    def check_rotate_shld(self, mod, rotate):
        m = machine(mod)
        step(mod, m, rotate, 3)
        self.assertIsNone(m.of, rotate)
        m = machine(mod)
        m.step(mod.Insn(0, 1, "shld", ("r", 0), ("r", 2), width=8, target=3))
        self.assertIsNone(m.of, "shld")
        with self.assertRaises(mod.Halt):
            m.condition(0)
    def check_count1_zero(self, mod, rotate):
        m = machine(mod)
        step(mod, m, "shl", 1)
        self.assertIsInstance(m.of, bool)
        m = machine(mod, 0x8000000000000000)
        step(mod, m, "sar", 1)
        self.assertFalse(m.of)
        m = machine(mod)
        step(mod, m, rotate, 1)
        self.assertIsInstance(m.of, bool)
        m = machine(mod)
        step(mod, m, "shl", 0)
        self.assertTrue(m.of)  # zero count preserves flags
    def test_a_shift(self): self.check_shift(A)
    def test_a_rotate_shld(self): self.check_rotate_shld(A, "rol")
    def test_a_count1_zero(self): self.check_count1_zero(A, "rol")
    def test_b_shift(self): self.check_shift(B)
    def test_b_rotate_shld(self): self.check_rotate_shld(B, "ror")
    def test_b_count1_zero(self): self.check_count1_zero(B, "ror")

if __name__ == "__main__":
    unittest.main()
