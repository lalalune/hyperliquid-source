import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

class BitTestImmTests(unittest.TestCase):
    def test_decode(self):
        for modrm, op in ((0xE3, "bt"), (0xEB, "btsi"), (0xF3, "btri"), (0xFB, "btci")):
            row = target.decode(window([0x48, 0x0F, 0xBA, modrm, 0x03]), 0x1000)
            self.assertEqual((row.op, row.width, row.b), (op, 8, ("i", 3)))
            self.assertEqual(row.a, ("r", target.RBX))
    def test_execute(self):
        machine = make()
        machine.regs[target.RBX] = 0
        machine.step(target.decode(window([0x48, 0x0F, 0xBA, 0xEB, 0x03]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 8)
        self.assertFalse(machine.cf)
        machine.step(target.decode(window([0x48, 0x0F, 0xBA, 0xFB, 0x03]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 0)
        self.assertTrue(machine.cf)
        machine.regs[target.RBX] = 0xFF
        machine.step(target.decode(window([0x48, 0x0F, 0xBA, 0xF3, 0x03]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 0xF7)
        self.assertTrue(machine.cf)
        machine.step(target.decode(window([0x48, 0x0F, 0xBA, 0xE3, 0x03]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 0xF7)
        self.assertFalse(machine.cf)
if __name__ == "__main__":
    unittest.main()
