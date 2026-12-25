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

class CmpxchgTests(unittest.TestCase):
    def test_decode_and_execute_match(self):
        row = target.decode(window([0x48, 0x0F, 0xB1, 0xCB]), 0x1000)
        self.assertEqual((row.op, row.width), ("cmpxchg", 8))
        self.assertEqual((row.a, row.b), (("r", target.RBX), ("r", target.RCX)))
        machine = make()
        machine.regs[target.RAX] = 7
        machine.regs[target.RBX] = 7
        machine.regs[target.RCX] = 9
        machine.step(row)
        self.assertEqual(machine.regs[target.RBX], 9)
        self.assertEqual(machine.regs[target.RAX], 7)
        self.assertTrue(machine.zf)
    def test_execute_mismatch_loads_accumulator(self):
        machine = make()
        machine.regs[target.RAX] = 7
        machine.regs[target.RBX] = 8
        machine.regs[target.RCX] = 9
        machine.step(target.decode(window([0x48, 0x0F, 0xB1, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 8)
        self.assertEqual(machine.regs[target.RAX], 8)
        self.assertFalse(machine.zf)
    def test_byte_form(self):
        row = target.decode(window([0x0F, 0xB0, 0xCB]), 0x1000)
        self.assertEqual((row.op, row.width), ("cmpxchg", 1))
        machine = make()
        machine.regs[target.RAX] = 0x11
        machine.regs[target.RBX] = 0x22
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX] & 0xFF, 0x22)
        self.assertFalse(machine.zf)
if __name__ == "__main__":
    unittest.main()
