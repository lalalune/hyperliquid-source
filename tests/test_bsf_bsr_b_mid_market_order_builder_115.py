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

class BsfBsrTests(unittest.TestCase):
    def test_decode(self):
        for raw, op in (([0x48, 0x0F, 0xBC, 0xCB], "bsf"), ([0xF3, 0x48, 0x0F, 0xBC, 0xCB], "tzcnt"),
                        ([0x48, 0x0F, 0xBD, 0xCB], "bsr"), ([0xF3, 0x48, 0x0F, 0xBD, 0xCB], "lzcnt")):
            row = target.decode(window(raw), 0x1000)
            self.assertEqual((row.op, row.width), (op, 8))
            self.assertEqual((row.a, row.b), (("r", target.RCX), ("r", target.RBX)))
    def test_execute(self):
        machine = make()
        machine.regs[target.RBX] = 0x10
        machine.step(target.decode(window([0x48, 0x0F, 0xBC, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RCX], 4)
        machine.regs[target.RBX] = 0x8000
        machine.step(target.decode(window([0x48, 0x0F, 0xBD, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RCX], 15)
        self.assertFalse(machine.zf)
        machine.regs[target.RBX] = 0
        with self.assertRaises(target.Halt):
            machine.step(target.decode(window([0x48, 0x0F, 0xBD, 0xCB]), 0x1000))
        self.assertTrue(machine.zf)
        machine.step(target.decode(window([0xF3, 0x48, 0x0F, 0xBD, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RCX], 64)
        self.assertTrue(machine.cf)
if __name__ == "__main__":
    unittest.main()
