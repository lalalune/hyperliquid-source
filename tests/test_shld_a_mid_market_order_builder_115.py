import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import mid_market_order_builder_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
    return machine

class ShldShrdTests(unittest.TestCase):
    def test_decode(self):
        for raw, op, target_ in (([0x48, 0x0F, 0xA4, 0xCB, 0x04], "shld", 4),
                                 ([0x48, 0x0F, 0xAC, 0xCB, 0x04], "shrd", 4),
                                 ([0x48, 0x0F, 0xA5, 0xCB], "shld", None),
                                 ([0x48, 0x0F, 0xAD, 0xCB], "shrd", None)):
            row = target.decode(window(raw), 0x1000)
            self.assertEqual((row.op, row.width, row.target), (op, 8, target_))
            self.assertEqual((row.a, row.b), (("r", target.RBX), ("r", target.RCX)))
    def test_execute(self):
        machine = make()
        machine.regs[target.RBX] = 0xF000000000000001
        machine.regs[target.RCX] = 0xF000000000000000
        machine.step(target.decode(window([0x48, 0x0F, 0xA4, 0xCB, 0x04]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 0x000000000000001F)
        self.assertTrue(machine.cf)
        machine.regs[target.RBX] = 0x000000000000001F
        machine.regs[target.RCX] = 0x0000000000000008
        machine.step(target.decode(window([0x48, 0x0F, 0xAC, 0xCB, 0x04]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 0x8000000000000001)
        machine.regs[target.RCX] = 0
        machine.step(target.decode(window([0x48, 0x0F, 0xA5, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 0x8000000000000001)
if __name__ == "__main__":
    unittest.main()
