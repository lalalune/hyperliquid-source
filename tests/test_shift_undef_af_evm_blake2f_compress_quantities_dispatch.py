import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import evm_blake2f_compress115 as snap
import quantities_dispatch115 as ref

class _Img:
    def relative(self): return {}

def insn(mod, op, a=("r", 0), b=("i", 1), width=8, target=None):
    return mod.Insn(0x1000, 3, op, a, b, width, target=target)

class ShiftUndefAf(unittest.TestCase):
    def check(self, mod):
        m = mod.Machine(_Img())
        self.assertIsNone(m.af)                                   # no AF slot value at start
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)   # add defines AF (bit-3 carry)
        m.regs[0] = 0x1234; m.step(insn(mod, "shl")); self.assertIsNone(m.af)  # SHL poisons AF
        m.add_sub(0x10, 0x01, 0, 8, True); self.assertIs(m.af, True)    # sub defines AF (bit-3 borrow)
        m.regs[0] = 0x1234; m.step(insn(mod, "shr", b=("i", 2))); self.assertIsNone(m.af)
        m.add_sub(0x0F, 0x00, 1, 8, False); self.assertIs(m.af, True)   # adc carry-in counts
        m.regs[0] = 0x1234; m.step(insn(mod, "sar")); self.assertIsNone(m.af)
        m.add_sub(0x10, 0x0F, 1, 8, True); self.assertIs(m.af, True)    # sbb borrow-in counts
        m.regs[0] = 0x1234; m.step(insn(mod, "shl", b=("i", 0))); self.assertIs(m.af, True)  # count 0 keeps flags
        m.set_logic(0x0F, 8); self.assertIsNone(m.af)             # AND/OR/XOR/TEST: AF undefined
        m.add_sub(0x10, 0x01, 0, 8, True); self.assertIs(m.af, True)
        m.regs[0] = 0x1234; m.regs[3] = 0x5678
        m.step(insn(mod, "shld", a=("r", 0), b=("r", 3), target=1)); self.assertIsNone(m.af)  # SHLD poisons
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        m.regs[0] = 3; m.step(insn(mod, "mul", a=("i", 4))); self.assertIsNone(m.af)  # MUL poisons
        m.regs[0] = 0x11; m.step(insn(mod, "neg", a=("r", 0), b=None)); self.assertIs(m.af, True)  # NEG defines AF
        m.regs[0] = 0x1234; m.step(insn(mod, "rol")); self.assertIsNone(m.af)  # ROL poisons
        m.add_sub(0x0F, 0x01, 0, 8, False)
        m.regs[0] = 0x1234; m.step(insn(mod, "ror", b=("i", 0))); self.assertIs(m.af, True)  # count 0 keeps
    def test_evm_blake2f_compress(self):
        self.check(snap)
    def test_quantities_dispatch(self):
        self.check(ref)

if __name__ == "__main__":
    unittest.main()
