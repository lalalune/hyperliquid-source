import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bridge_eth_event_wire_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

class BsfTests(unittest.TestCase):
    def test_decode_plain_and_tzcnt(self):
        row = target.decode(window([0x48, 0x0F, 0xBC, 0xCB]), 0x1000)
        self.assertEqual((row.op, row.width), ("bsf", 8))
        self.assertEqual((row.a, row.b), (("r", target.RCX), ("r", target.RBX)))
        row = target.decode(window([0xF3, 0x48, 0x0F, 0xBC, 0xCB]), 0x1000)
        self.assertEqual(row.op, "tzcnt")
    def test_execute_and_zero(self):
        machine = make()
        machine.regs[target.RBX] = 0x10
        machine.step(target.decode(window([0x48, 0x0F, 0xBC, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RCX], 4)
        self.assertFalse(machine.zf)
        machine.regs[target.RBX] = 0
        with self.assertRaises(target.Halt):
            machine.step(target.decode(window([0x48, 0x0F, 0xBC, 0xCB]), 0x1000))
        self.assertTrue(machine.zf)
if __name__ == "__main__":
    unittest.main()
