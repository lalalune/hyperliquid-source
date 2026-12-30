import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import evm_l1_to_evm_transfer_115 as l1
import re11_stack_control115 as stack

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
        m.flags_add(0x0F, 0x01, 64); self.assertIs(m.af, True)
        shift(m, 4, 1); self.assertIsNone(m.af)
        m.flags_sub(0x10, 0x01, 64); self.assertIs(m.af, True)
        shift(m, 5, 2); self.assertIsNone(m.af)
        m.cf = True; m.flags_adc(0x0F, 0x00, 64); self.assertIs(m.af, True)
        shift(m, 0, 1); self.assertIsNone(m.af)
        m.cf = True; m.flags_sbb(0x10, 0x0F, 64); self.assertIs(m.af, True)
        shift(m, 4, 0); self.assertIs(m.af, True)
    def test_l1(self): self.check(l1)
    def test_stack(self): self.check(stack)

if __name__ == "__main__":
    unittest.main()
