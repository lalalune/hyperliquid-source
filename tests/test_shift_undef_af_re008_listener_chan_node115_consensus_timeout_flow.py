import importlib.util, pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
class ShiftUndefAf(unittest.TestCase):
    def check(self, mod):
        m = mod.Machine(None)
        self.assertIsNone(m.af)  # starts undefined, not False
        # add defines AF: 0x0F + 1 carries out of bit 3
        m.add_sub(0x0F, 1, 0, 8, False); self.assertIs(m.af, True)
        # adc carry-in counts: 0x0F + 0 + carry1
        m.add_sub(0x0F, 0, 1, 8, False); self.assertIs(m.af, True)
        # sub borrow: 0x10 - 1 borrows into bit 4; sbb carry-in counts
        m.add_sub(0x10, 1, 0, 8, True); self.assertIs(m.af, True)
        m.add_sub(0x10, 0, 1, 8, True); self.assertIs(m.af, True)
        m.add_sub(0x11, 1, 0, 8, True); self.assertIs(m.af, False)
        # logic poisons
        m.set_logic(1, 8); self.assertIsNone(m.af)
        def row(op, a=("r",0), b=("i",1), width=8, target=None):
            return mod.Insn(0x1000, 1, op, a, b, width, None, target)
        # shl count nonzero poisons (via set_logic); count 0 preserves
        m.af = True; m.regs[0] = 0x10; m.step(row("shl")); self.assertIsNone(m.af)
        m.af = True; m.step(row("shl", b=("i",0))); self.assertIs(m.af, True)
        m.af = False; m.step(row("shr", b=("i",0))); self.assertIs(m.af, False)
        m.af = True; m.step(row("sar")); self.assertIsNone(m.af)
        # rol/ror nonzero poison, zero preserves
        m.af = True; m.step(row("rol")); self.assertIsNone(m.af)
        m.af = True; m.step(row("ror", b=("i",0))); self.assertIs(m.af, True)
        # shld nonzero poisons
        m.af = True; m.regs[0]=0x10; m.regs[1]=0x20
        m.step(row("shld", b=("r",1), target=1)); self.assertIsNone(m.af)
        # mul/div poison
        m.af = True; m.regs[0]=3; m.regs[1]=4; m.step(row("mul", a=("r",1))); self.assertIsNone(m.af)
        m.af = True; m.regs[0]=12; m.regs[2]=0; m.regs[1]=4; m.step(row("div", a=("r",1))); self.assertIsNone(m.af)
        # NEG defines AF via add_sub (not poisoned): 0 - 0x11 borrows
        m.af = None; m.regs[0]=0x11; m.step(row("neg")); self.assertIs(m.af, True)
        # inc defines AF, CF preserved
        m.cf = True; m.regs[0]=0x0F; m.step(row("inc")); self.assertIs(m.af, True); self.assertIs(m.cf, True)
    def test_re008_listener_chan(self): self.check(load("re008_listener_chan_115"))
    def test_node115_consensus_timeout_flow(self): self.check(load("node115_consensus_timeout_flow"))
if __name__ == "__main__": unittest.main()
