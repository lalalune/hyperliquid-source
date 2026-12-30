import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import re11_account_load115 as acct
import re11_state_map_ops115 as smap

def shift(m, kind, count):
    form = {"op": 0xc1, "size": 64, "len": 4, "rm": ("r", 0), "reg": kind,
            "imm": count, "rex": 8, "rep": False, "target": 0}
    m.fetch = lambda va: form
    m.regs[0] = 0x1234
    m.step(0x1000)

class ShiftUndefAf(unittest.TestCase):
    def check(self, mod):
        m = mod.Mach(None)
        self.assertIs(m.af, False)
        m.flags_add(0x0F, 0x01, 64); self.assertIs(m.af, True)
        shift(m, 4, 1); self.assertIsNone(m.af)   # SHL poisons AF
        m.flags_sub(0x10, 0x01, 64); self.assertIs(m.af, True)
        shift(m, 5, 2); self.assertIsNone(m.af)   # SHR poisons AF
        m.cf = True; m.flags_adc(0x0F, 0x00, 64); self.assertIs(m.af, True)
        shift(m, 0, 1); self.assertIsNone(m.af)   # ROL poisons AF
        m.cf = True; m.flags_sbb(0x10, 0x0F, 64); self.assertIs(m.af, True)
        shift(m, 4, 0); self.assertIs(m.af, True)  # zero count keeps flags
    def test_acct(self): self.check(acct)
    def test_smap(self): self.check(smap)

if __name__ == "__main__":
    unittest.main()
