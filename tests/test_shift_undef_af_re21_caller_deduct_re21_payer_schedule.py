import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import re21_caller_deduct115 as caller
import re21_payer_schedule115 as payer

def shift(m, kind, count):
    form = {"op": 0xc1, "size": 64, "len": 4, "rm": ("r", 0), "reg": kind,
            "imm": count, "rex": 8, "rep": False, "target": 0}
    m.fetch = lambda va: form
    m.regs[0] = 0x1234
    m.step(0x1000)

class ShiftUndefAf(unittest.TestCase):
    def check(self, mod):
        m = mod.Machine(None)
        self.assertIs(m.af, False)
        m.flags_add(0x0F, 0x01, 64); self.assertIs(m.af, True)   # bit-3 carry
        shift(m, 4, 1); self.assertIsNone(m.af)                  # shl: AF undefined
        m.flags_sub(0x10, 0x01, 64); self.assertIs(m.af, True)   # borrow into bit 4
        shift(m, 5, 2); self.assertIsNone(m.af)                  # shr: AF undefined
        m.cf = True; m.flags_adc(0x0F, 0x00, 64); self.assertIs(m.af, True)
        shift(m, 0, 1); self.assertIsNone(m.af)                  # rol: AF undefined
        m.cf = True; m.flags_sbb(0x10, 0x0F, 64); self.assertIs(m.af, True)
        shift(m, 4, 0); self.assertIs(m.af, True)                # zero count keeps flags
    def test_caller(self): self.check(caller)
    def test_payer(self): self.check(payer)

if __name__ == "__main__":
    unittest.main()
