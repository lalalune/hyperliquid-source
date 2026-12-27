import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.df = False
    return machine

def pack(text):
    return int.from_bytes(text.encode().ljust(16, b"\0")[:16], "little")

class PcmpistriTests(unittest.TestCase):
    def run_op(self, machine, opcode, imm):
        row = target.decode(
            window([0x66, 0x0F, 0x3A, opcode, 0xCA, imm]), 0x1000)
        machine.step(row)
        return row

    def test_equal_any_index(self):
        machine = make()
        machine.xmm[1] = pack("xyz")
        machine.xmm[2] = pack("hello x")
        row = self.run_op(machine, 0x63, 0x00)
        self.assertEqual(row.op, "pcmpistri")
        self.assertEqual(machine.regs[target.RCX], 6)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.sf)

    def test_ranges_and_ordered_index(self):
        machine = make()
        machine.xmm[1] = pack("az")
        machine.xmm[2] = pack("9a")
        self.run_op(machine, 0x63, 0x04)
        self.assertEqual(machine.regs[target.RCX], 1)
        machine.xmm[1] = pack("ell")
        machine.xmm[2] = pack("hello")
        self.run_op(machine, 0x63, 0x0C)
        self.assertEqual(machine.regs[target.RCX], 1)

    def test_equal_each_mask(self):
        machine = make()
        machine.xmm[1] = pack("abc")
        machine.xmm[2] = pack("abd")
        row = self.run_op(machine, 0x62, 0x08)
        self.assertEqual(row.op, "pcmpistrm")
        self.assertEqual(machine.xmm[0], 0xFFFB)

    def test_explicit_masked_polarity(self):
        machine = make()
        machine.xmm[1] = pack("abc")
        machine.xmm[2] = pack("abd")
        machine.regs[target.RAX] = 3
        machine.regs[target.RDX] = 3
        row = self.run_op(machine, 0x60, 0x28)
        self.assertEqual(row.op, "pcmpestrm")
        self.assertEqual(machine.xmm[0], 0b011)
        self.assertTrue(machine.cf)

    def test_negative_masked_and_no_match_index(self):
        machine = make()
        machine.xmm[1] = pack("x")
        machine.xmm[2] = pack("axb")
        self.run_op(machine, 0x62, 0x30)
        self.assertEqual(machine.xmm[0], 0b101)
        machine.xmm[2] = pack("abc")
        row = self.run_op(machine, 0x61, 0x00)
        self.assertEqual(row.op, "pcmpestri")
        machine.regs[target.RAX] = 1
        machine.regs[target.RDX] = 3
        self.run_op(machine, 0x61, 0x00)
        self.assertEqual(machine.regs[target.RCX], 16)
        self.assertFalse(machine.cf)

if __name__ == "__main__":
    unittest.main()
