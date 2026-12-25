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

class MovsxTests(unittest.TestCase):
    def test_decode_and_execute_byte(self):
        row = target.decode(window([0x48, 0x0F, 0xBE, 0xCB]), 0x1000)
        self.assertEqual((row.op, row.width, row.cc), ("movsx", 8, 1))
        self.assertEqual((row.a, row.b), (("r", target.RCX), ("r", target.RBX)))
        machine = make()
        machine.regs[target.RBX] = 0x80
        machine.step(row)
        self.assertEqual(machine.regs[target.RCX], 0xFFFFFFFFFFFFFF80)
        machine.regs[target.RBX] = 0x7F
        machine.step(target.decode(window([0x48, 0x0F, 0xBE, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RCX], 0x7F)
    def test_execute_word_and_high_byte_refused(self):
        machine = make()
        machine.regs[target.RBX] = 0x8000
        machine.step(target.decode(window([0x48, 0x0F, 0xBF, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RCX], 0xFFFFFFFFFFFF8000)
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0xBE, 0xDC]), 0x1000)
if __name__ == "__main__":
    unittest.main()
