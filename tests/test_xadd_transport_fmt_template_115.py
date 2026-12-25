import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_fmt_template_115 as target  # noqa: E402

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.known = [(1 << 64) - 1] * 16
    machine.pc = 0x1000
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

class XaddTests(unittest.TestCase):
    def test_decode_byte_and_qword(self):
        va, mn, ops, nxt = target.Decoder(bytes([0x0F, 0xC0, 0xC3]), 0x1000).decode(0)
        self.assertEqual(mn, "xadd")
        self.assertEqual(ops, [("r", 3, 1), ("r", 0, 1)])
        self.assertEqual(nxt, 0x1003)
        va, mn, ops, nxt = target.Decoder(bytes([0x48, 0x0F, 0xC1, 0xCB]), 0x1000).decode(0)
        self.assertEqual(mn, "xadd")
        self.assertEqual(ops, [("r", 3, 8), ("r", 1, 8)])
    def test_byte_exchange_and_add(self):
        machine = make()
        machine.regs[3] = 0xF0
        machine.regs[0] = 0x20
        machine.i_xadd([("r", 3, 1), ("r", 0, 1)])
        self.assertEqual(machine.regs[3] & 0xFF, 0x10)
        self.assertEqual(machine.regs[0] & 0xFF, 0xF0)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)
    def test_qword_and_same_register(self):
        machine = make()
        machine.regs[3] = 7
        machine.regs[1] = 5
        machine.i_xadd([("r", 3, 8), ("r", 1, 8)])
        self.assertEqual((machine.regs[3], machine.regs[1]), (12, 7))
        machine.i_xadd([("r", 3, 8), ("r", 3, 8)])
        self.assertEqual(machine.regs[3], 12)
    def test_high_byte_refused_without_rex(self):
        for raw in ([0x0F, 0xC0, 0xE3], [0x0F, 0xC0, 0xC4]):
            with self.assertRaises(Exception):
                target.Decoder(bytes(raw), 0x1000).decode(0)
        va, mn, ops, nxt = target.Decoder(bytes([0x40, 0x0F, 0xC0, 0xE3]), 0x1000).decode(0)
        self.assertEqual(ops, [("r", 3, 1), ("r", 4, 1)])
if __name__ == "__main__":
    unittest.main()
