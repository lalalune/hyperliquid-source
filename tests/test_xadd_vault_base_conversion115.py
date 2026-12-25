import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import vault_base_conversion115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

class XaddTests(unittest.TestCase):
    def test_decode_byte_and_qword(self):
        row = target.decode(window([0x0F, 0xC0, 0xC3]), 0x1000)
        self.assertEqual((row.op, row.width), ("xadd", 1))
        self.assertEqual((row.a, row.b), (("r", target.RBX), ("r", target.RAX)))
        row = target.decode(window([0x48, 0x0F, 0xC1, 0xCB]), 0x1000)
        self.assertEqual((row.op, row.width), ("xadd", 8))
        self.assertEqual((row.a, row.b), (("r", target.RBX), ("r", target.RCX)))
    def test_byte_exchange_and_add(self):
        machine = make()
        machine.regs[target.RBX] = 0xF0
        machine.regs[target.RAX] = 0x20
        machine.step(target.Insn(0x1000, 3, "xadd", ("r", target.RBX), ("r", target.RAX), width=1))
        self.assertEqual(machine.regs[target.RBX] & 0xFF, 0x10)
        self.assertEqual(machine.regs[target.RAX] & 0xFF, 0xF0)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)
    def test_qword_and_same_register(self):
        machine = make()
        machine.regs[target.RBX] = 7
        machine.regs[target.RCX] = 5
        machine.step(target.decode(window([0x48, 0x0F, 0xC1, 0xCB]), 0x1000))
        self.assertEqual((machine.regs[target.RBX], machine.regs[target.RCX]), (12, 7))
        machine.step(target.Insn(0x1000, 4, "xadd", ("r", target.RBX), ("r", target.RBX), width=8))
        self.assertEqual(machine.regs[target.RBX], 24)  # measured on x86-64: the sum is written last
    def test_high_byte_refused_without_rex(self):
        for raw in ([0x0F, 0xC0, 0xE3], [0x0F, 0xC0, 0xC4]):
            with self.assertRaises(target.EvidenceError):
                target.decode(window(raw), 0x1000)
        row = target.decode(window([0x40, 0x0F, 0xC0, 0xE3]), 0x1000)
        self.assertEqual((row.op, row.width), ("xadd", 1))
        self.assertEqual((row.a, row.b), (("r", target.RBX), ("r", target.RSP)))
if __name__ == "__main__":
    unittest.main()
