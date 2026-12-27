import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_validator_nested_key115 as target  # noqa: E402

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

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
    return machine

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

class PabsTests(unittest.TestCase):
    def run_op(self, code, values, size):
        machine = make()
        machine.xmm[1] = pack(values, size)
        row = target.decode(window([0x66, 0x0F, 0x38, code, 0xC1]), 0x1000)
        machine.step(row)
        return row, machine.xmm[0]

    def test_pabsb(self):
        row, result = self.run_op(0x1C, [-128, -5, 0, 7] * 4, 1)
        self.assertEqual(row.op, "pabsb")
        self.assertEqual(result, pack([128, 5, 0, 7] * 4, 1))

    def test_pabsw(self):
        row, result = self.run_op(0x1D, [-32768, -5, 0, 7] * 2, 2)
        self.assertEqual(row.op, "pabsw")
        self.assertEqual(result, pack([32768, 5, 0, 7] * 2, 2))

    def test_pabsd(self):
        row, result = self.run_op(0x1E, [-2147483648, -5, 0, 7], 4)
        self.assertEqual(row.op, "pabsd")
        self.assertEqual(result, pack([2147483648, 5, 0, 7], 4))

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x1C, 0xC1]), 0x1000)

if __name__ == "__main__":
    unittest.main()
