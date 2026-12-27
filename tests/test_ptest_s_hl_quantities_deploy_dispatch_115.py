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

def lanes(value, size):
    return [(value >> shift) & ((1 << (8 * size)) - 1)
            for shift in range(0, 128, 8 * size)]

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

class PtestPblendvbTests(unittest.TestCase):
    def test_ptest_flags(self):
        row = target.decode(window([0x66, 0x0F, 0x38, 0x17, 0xC1]), 0x1000)
        self.assertEqual((row.op, row.width), ("ptest", 16))
        machine = make()
        machine.xmm[0] = 0xFF00
        machine.xmm[1] = 0x0FF0
        machine.sf = machine.of = machine.pf = True
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.sf or machine.of or machine.pf)
        machine.xmm[1] = 0xFF00
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertTrue(machine.cf)
        machine.xmm[1] = 0x00FF
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
        self.assertEqual(machine.xmm[0], 0xFF00)

    def test_pblendvb_uses_xmm0_mask(self):
        machine = make()
        machine.xmm[0] = pack([0x80, 0x00, 0xFF, 0x7F] + [0] * 12, 1)
        machine.xmm[2] = pack(list(range(16, 32)), 1)
        machine.xmm[1] = pack(list(range(16)), 1)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x10, 0xD1]), 0x1000)
        self.assertEqual(row.op, "pblendvb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[2], 1),
                         [0, 17, 2, 19] + list(range(20, 32)))

    def test_bare_forms_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x17, 0xC1]), 0x1000)
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x10, 0xC1]), 0x1000)

if __name__ == "__main__":
    unittest.main()
