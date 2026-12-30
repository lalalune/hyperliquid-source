import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import re007_oracle_sum_115 as oracle
import quantity_pass_x86_115 as quantity

class ShiftUndefAf(unittest.TestCase):
    def check(self, mod):
        m = mod.Machine(None)
        self.assertIs(m.af, False)
        def shift(op, count):
            m.regs[0] = 0x1234; m.regs[3] = 0x5678
            if op in ("shld", "shrd"):
                row = mod.Insn(0x1000, 5, op, ("r", 0), ("r", 3), width=8, target=count)
            else:
                row = mod.Insn(0x1000, 4, op, ("r", 0), ("i", count), width=8)
            m.step(row)
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        shift("shl", 1); self.assertIsNone(m.af)
        m.add_sub(0x10, 0x01, 0, 8, True); self.assertIs(m.af, True)
        shift("shr", 2); self.assertIsNone(m.af)
        m.add_sub(0x0F, 0x00, 1, 8, False); self.assertIs(m.af, True)   # adc carry-in
        shift("sar", 1); self.assertIsNone(m.af)
        m.add_sub(0x10, 0x0F, 1, 8, True); self.assertIs(m.af, True)    # sbb borrow-in
        shift("rol", 1); self.assertIsNone(m.af)
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        shift("ror", 1); self.assertIsNone(m.af)
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        shift("shld", 2); self.assertIsNone(m.af)
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        shift("shrd", 2); self.assertIsNone(m.af)
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        shift("shl", 0); self.assertIs(m.af, True)   # zero count keeps AF
        shift("rol", 0); self.assertIs(m.af, True)
        shift("shld", 0); self.assertIs(m.af, True)

    def test_re007_oracle_sum(self):
        self.check(oracle)

    def test_quantity_pass_x86(self):
        self.check(quantity)

if __name__ == "__main__":
    unittest.main()
