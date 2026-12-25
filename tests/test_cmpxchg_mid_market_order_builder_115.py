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
    def test_decode_byte_and_qword(self):
        row = target.decode(window([0x0F, 0xB0, 0xC3]), 0x1000)
        self.assertEqual((row.op, row.width), ("cmpxchg", 1))
        self.assertEqual((row.a, row.b), (("r", target.RBX), ("r", target.RAX)))
        row = target.decode(window([0x48, 0x0F, 0xB1, 0xC3]), 0x1000)
        self.assertEqual((row.op, row.width), ("cmpxchg", 8))
    def test_byte_match_and_mismatch(self):
        machine = make()
        machine.regs[target.RAX] = 5
        machine.regs[target.RBX] = 5
        machine.regs[target.RCX] = 9
        machine.step(target.Insn(0x1000, 3, "cmpxchg", ("r", target.RBX), ("r", target.RCX), width=1))
        self.assertEqual(machine.regs[target.RBX] & 0xFF, 9)
        self.assertTrue(machine.zf)
        machine = make()
        machine.regs[target.RAX] = 4
        machine.regs[target.RBX] = 5
        machine.regs[target.RCX] = 9
        machine.step(target.Insn(0x1000, 3, "cmpxchg", ("r", target.RBX), ("r", target.RCX), width=1))
        self.assertEqual(machine.regs[target.RBX] & 0xFF, 5)
        self.assertEqual(machine.regs[target.RAX] & 0xFF, 5)
        self.assertFalse(machine.zf)
    def test_qword_mismatch_loads_rax(self):
        machine = make()
        machine.regs[target.RAX] = 7
        machine.regs[target.RBX] = 8
        machine.regs[target.RCX] = 9
        machine.step(target.decode(window([0x48, 0x0F, 0xB1, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 8)
        self.assertEqual(machine.regs[target.RAX], 8)
        self.assertFalse(machine.zf)
    def test_high_byte_refused_without_rex(self):
        for raw in ([0x0F, 0xB0, 0xE3], [0x0F, 0xB0, 0xC4]):
            with self.assertRaises(target.EvidenceError):
                target.decode(window(raw), 0x1000)
        row = target.decode(window([0x40, 0x0F, 0xB0, 0xE3]), 0x1000)
        self.assertEqual((row.op, row.width), ("cmpxchg", 1))
        self.assertEqual((row.a, row.b), (("r", target.RBX), ("r", target.RSP)))
if __name__ == "__main__":
    unittest.main()
