import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bole_index_writer_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

class PopcntTests(unittest.TestCase):
    def test_decode_and_execute(self):
        row = target.decode(window([0xF3, 0x48, 0x0F, 0xB8, 0xCB]), 0x1000)
        self.assertEqual((row.op, row.width), ("popcnt", 8))
        self.assertEqual((row.a, row.b), (("r", target.RCX), ("r", target.RBX)))
        machine = make()
        machine.cf = machine.of = machine.sf = machine.pf = True
        machine.regs[target.RBX] = 0b1011
        machine.step(row)
        self.assertEqual(machine.regs[target.RCX], 3)
        self.assertFalse(machine.cf or machine.of or machine.sf or machine.pf or machine.zf)
        machine.regs[target.RBX] = 0
        machine.step(target.decode(window([0xF3, 0x48, 0x0F, 0xB8, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RCX], 0)
        self.assertTrue(machine.zf)
if __name__ == "__main__":
    unittest.main()
