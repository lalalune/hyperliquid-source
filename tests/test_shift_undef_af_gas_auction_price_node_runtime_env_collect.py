import importlib.util, pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
class ShiftUndefAf(unittest.TestCase):
    def test_gas_auction_price(self):
        mod = load("gas_auction_price"); m = mod.Machine(None)
        self.assertIsNone(m.af)
        m.add_sub(0x0F, 1, 0, 8, False); self.assertIs(m.af, True)
        m.add_sub(0x0F, 0, 1, 8, False); self.assertIs(m.af, True)  # adc carry-in
        m.add_sub(0x10, 1, 0, 8, True); self.assertIs(m.af, True)
        m.add_sub(0x10, 0, 1, 8, True); self.assertIs(m.af, True)  # sbb carry-in
        m.add_sub(0x11, 1, 0, 8, True); self.assertIs(m.af, False)
        m.set_logic(1, 8); self.assertIsNone(m.af)
        def row(op, a=("r",0), b=("i",1), width=8, target=None):
            return mod.Insn(0x1000, 1, op, a, b, width, None, target)
        m.af = True; m.regs[0] = 0x10; m.step(row("shl")); self.assertIsNone(m.af)
        m.af = True; m.step(row("shl", b=("i",0))); self.assertIs(m.af, True)
        m.af = False; m.step(row("shr", b=("i",0))); self.assertIs(m.af, False)
        m.af = True; m.step(row("sar")); self.assertIsNone(m.af)
        m.af = True; m.step(row("rol")); self.assertIsNone(m.af)
        m.af = True; m.step(row("ror", b=("i",0))); self.assertIs(m.af, True)
        m.af = True; m.regs[0]=0x10; m.regs[1]=0x20
        m.step(row("shld", b=("r",1), target=1)); self.assertIsNone(m.af)
        m.af = True; m.regs[0]=3; m.regs[1]=4; m.step(row("mul", a=("r",1))); self.assertIsNone(m.af)
        m.af = True; m.regs[0]=12; m.regs[2]=0; m.regs[1]=4; m.step(row("div", a=("r",1))); self.assertIsNone(m.af)
        m.af = None; m.regs[0]=0x11; m.step(row("neg")); self.assertIs(m.af, True)
        m.cf = True; m.regs[0]=0x0F; m.step(row("inc")); self.assertIs(m.af, True); self.assertIs(m.cf, True)
    def test_node_runtime_env_collect(self):
        mod = load("node_runtime_env_collect"); cpu = mod.Cpu(None)
        self.assertIsNone(cpu.af)
        mod.flags_arith(cpu, 'add', 0x0F, 1, 64); self.assertIs(cpu.af, True)
        mod.flags_arith(cpu, 'sub', 0x10, 1, 64); self.assertIs(cpu.af, True)
        mod.flags_arith(cpu, 'cmp', 0x11, 1, 64); self.assertIs(cpu.af, False)
        mod.flags_arith(cpu, 'and', 1, 1, 64); self.assertIsNone(cpu.af)
        mod.flags_arith(cpu, 'xor', 1, 1, 64); self.assertIsNone(cpu.af)
        # shift_fn: sub 4 = shl, else shr/sar; nonzero poisons, zero keeps
        cpu.r[0] = 0x10
        opnd = mod.operand(('r', 0), 0x1000)
        cpu.af = True; mod.shift_fn(4, opnd, 1, 64)(cpu); self.assertIsNone(cpu.af)
        cpu.af = True; mod.shift_fn(5, opnd, 0, 64)(cpu); self.assertIs(cpu.af, True)
        cpu.af = False; mod.shift_fn(5, opnd, 1, 64)(cpu); self.assertIsNone(cpu.af)
        # neg defines AF via flags_arith sub (not poisoned); inc defines, CF kept
        cpu.r[0] = 0x11; cpu.af = None; mod.neg_fn(opnd, 64)(cpu); self.assertIs(cpu.af, True)
        cpu.r[0] = 0x0F; cpu.cf = True; mod.incdec_fn(0, opnd, 64)(cpu)
        self.assertIs(cpu.af, True); self.assertIs(cpu.cf, True)
if __name__ == "__main__": unittest.main()
