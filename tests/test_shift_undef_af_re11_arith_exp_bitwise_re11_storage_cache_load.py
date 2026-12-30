import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import re11_arith_exp_bitwise115 as arith_exp_bitwise
import re11_storage_cache_load115 as storage_cache_load

def shift(m, kind, count):
    form = {"op": 0xc1, "size": 64, "len": 4, "rm": ("r", 0), "reg": kind,
            "imm": count, "rex": 8, "rep": False, "target": 0}
    m.fetch = lambda va: form
    m.regs[0] = 0x1234
    m.step(0x1000)

def shift_cl(m, kind, count):
    form = {"op": 0xd3, "size": 64, "len": 3, "rm": ("r", 0), "reg": kind,
            "imm": 0, "rex": 8, "rep": False, "target": 0}
    m.fetch = lambda va: form
    m.regs[0] = 0x1234; m.regs[1] = count
    m.step(0x1000)

def shld(m, count):
    form = {"op": 0x0fa5, "size": 64, "len": 4, "rm": ("r", 0), "reg": 3,
            "imm": 0, "rex": 8, "rep": False, "target": 0}
    m.fetch = lambda va: form
    m.regs[0] = 0x1234; m.regs[3] = 0x5678; m.regs[1] = count
    m.step(0x1000)

class ShiftUndefAf(unittest.TestCase):
    def check(self, mod, sar=True):
        m = mod.Machine(None)
        self.assertIs(m.af, False)
        m.flags_add(0x0F, 0x01, 64); self.assertIs(m.af, True)
        shift(m, 4, 1); self.assertIsNone(m.af)          # shl
        m.flags_sub(0x10, 0x01, 64); self.assertIs(m.af, True)
        shift(m, 5, 2); self.assertIsNone(m.af)          # shr
        m.cf = True; m.flags_adc(0x0F, 0x00, 64); self.assertIs(m.af, True)
        if sar:
            shift(m, 7, 1); self.assertIsNone(m.af)      # sar
        m.cf = True; m.flags_sbb(0x10, 0x0F, 64); self.assertIs(m.af, True)
        shift(m, 0, 1); self.assertIsNone(m.af)          # rol
        m.flags_add(0x0F, 0x01, 64); self.assertIs(m.af, True)
        shift_cl(m, 4, 3); self.assertIsNone(m.af)       # shl by CL
        m.flags_add(0x0F, 0x01, 64); self.assertIs(m.af, True)
        shld(m, 2); self.assertIsNone(m.af)              # shld
        m.flags_add(0x0F, 0x01, 64); self.assertIs(m.af, True)
        shift(m, 4, 0); self.assertIs(m.af, True)        # zero count keeps AF
        shift_cl(m, 5, 0); self.assertIs(m.af, True)
        shld(m, 0); self.assertIs(m.af, True)
    def test_arith_exp_bitwise(self): self.check(arith_exp_bitwise)
    def test_storage_cache_load(self): self.check(storage_cache_load, sar=False)

if __name__ == "__main__":
    unittest.main()
