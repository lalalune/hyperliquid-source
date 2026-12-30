import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import hl_storage_owned_home_path_115 as storage
import hl_quantities_deploy_dispatch_115 as deploy

class ShiftUndefAf(unittest.TestCase):
    def check(self, mod):
        m = mod.Machine(None)
        self.assertIsNone(m.af)  # undefined at construction, not False
        # add_sub defines AF from bit 3 incl. carry-in
        m.add_sub(0x0F, 0x01, 0, 1, False); self.assertIs(m.af, True)
        m.add_sub(0x0E, 0x01, 0, 1, False); self.assertIs(m.af, False)
        m.add_sub(0x0E, 0x00, 1, 1, False); self.assertIs(m.af, False)
        m.add_sub(0x0F, 0x00, 1, 1, False); self.assertIs(m.af, True)  # adc carry-in
        m.add_sub(0x10, 0x01, 0, 1, True); self.assertIs(m.af, True)
        m.add_sub(0x11, 0x01, 0, 1, True); self.assertIs(m.af, False)
        m.add_sub(0x10, 0x00, 1, 1, True); self.assertIs(m.af, True)  # sbb borrow-in
        # logic / nonzero shift poison via set_logic
        m.af = True; m.set_logic(0x12, 1); self.assertIsNone(m.af)
        # step-level: shl count 0 keeps AF, count nonzero poisons
        m.regs[mod.RAX] = 0x10; m.af = True
        m.step(mod.Insn(0x1000, 3, "shl", ("r", mod.RAX), ("i", 0), width=8))
        self.assertIs(m.af, True)
        m.step(mod.Insn(0x1000, 3, "shl", ("r", mod.RAX), ("i", 1), width=8))
        self.assertIsNone(m.af)
        for op in ("shr", "sar"):
            m.regs[mod.RAX] = 0x10; m.af = False
            m.step(mod.Insn(0x1000, 3, op, ("r", mod.RAX), ("i", 1), width=8))
            self.assertIsNone(m.af, op)
        # rol/ror: count 0 keeps, nonzero poisons
        m.regs[mod.RAX] = 0x10; m.af = True
        m.step(mod.Insn(0x1000, 3, "rol", ("r", mod.RAX), ("i", 0), width=8))
        self.assertIs(m.af, True)
        m.step(mod.Insn(0x1000, 3, "ror", ("r", mod.RAX), ("i", 1), width=8))
        self.assertIsNone(m.af)
        # shld nonzero poisons, count 0 keeps
        m.regs[mod.RAX] = 0x10; m.regs[mod.RCX] = 0; m.af = True
        m.step(mod.Insn(0x1000, 4, "shld", ("r", mod.RAX), ("r", mod.RCX), width=8, target=0))
        self.assertIs(m.af, True)
        m.step(mod.Insn(0x1000, 4, "shld", ("r", mod.RAX), ("r", mod.RCX), width=8, target=1))
        self.assertIsNone(m.af)
        # mul poisons; neg defines AF (not poisoned)
        m.regs[mod.RAX] = 3; m.af = True
        m.step(mod.Insn(0x1000, 3, "mul", ("r", mod.RCX), None, width=8))
        self.assertIsNone(m.af)
        m.regs[mod.RAX] = 0x11
        m.step(mod.Insn(0x1000, 3, "neg", ("r", mod.RAX), None, width=8))
        self.assertIs(m.af, True)  # 0 - 0x11 borrows out of bit 3
    def test_storage(self): self.check(storage)
    def test_deploy(self): self.check(deploy)

if __name__ == "__main__":
    unittest.main()
