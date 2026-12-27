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

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
    return machine

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

class PminmaxTests(unittest.TestCase):
    def run_op(self, code, left, right, size):
        machine = make()
        machine.xmm[0] = pack(left, size)
        machine.xmm[1] = pack(right, size)
        row = target.decode(window([0x66, 0x0F, 0x38, code, 0xC1]), 0x1000)
        machine.step(row)
        return row, machine.xmm[0]

    def test_pminsb_signed_bytes(self):
        row, result = self.run_op(0x38, [-5, 3] * 8, [2, -9] * 8, 1)
        self.assertEqual(row.op, "pminsb")
        self.assertEqual(result, pack([-5, -9] * 8, 1))

    def test_pmaxsb_signed_bytes(self):
        row, result = self.run_op(0x3C, [-5, 3] * 8, [2, -9] * 8, 1)
        self.assertEqual(row.op, "pmaxsb")
        self.assertEqual(result, pack([2, 3] * 8, 1))

    def test_pminuw_unsigned_words(self):
        row, result = self.run_op(0x3A, [0xFFFF, 7] * 4, [1, 9] * 4, 2)
        self.assertEqual(row.op, "pminuw")
        self.assertEqual(result, pack([1, 7] * 4, 2))

    def test_pmaxud_unsigned_dwords(self):
        row, result = self.run_op(0x3F, [0xFFFFFFFF, 7, 0, 5],
                                  [1, 9, 0x80000000, 5], 4)
        self.assertEqual(row.op, "pmaxud")
        self.assertEqual(result, pack([0xFFFFFFFF, 9, 0x80000000, 5], 4))

    def test_pminsd_signed_dwords(self):
        row, result = self.run_op(0x39, [-5, 7, 0, -1], [2, -9, -3, -1], 4)
        self.assertEqual(row.op, "pminsd")
        self.assertEqual(result, pack([-5, -9, -3, -1], 4))

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x38, 0xC1]), 0x1000)

if __name__ == "__main__":
    unittest.main()
