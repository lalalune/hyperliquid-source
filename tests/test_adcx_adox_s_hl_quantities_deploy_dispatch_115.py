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

class AdcxAdoxTests(unittest.TestCase):
    def test_adcx_uses_and_sets_only_cf(self):
        machine = make()
        machine.regs[1] = 0xFFFFFFFF
        machine.regs[2] = 1
        machine.cf = True
        machine.of = True
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0xF6, 0xCA]), 0x1000)
        self.assertEqual(row.op, "adcx")
        machine.step(row)
        self.assertEqual(machine.regs[1], 1)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)

    def test_adox_uses_and_sets_only_of(self):
        machine = make()
        machine.regs[1] = 0xFFFFFFFF
        machine.regs[2] = 0
        machine.cf = True
        machine.of = True
        row = target.decode(
            window([0xF3, 0x0F, 0x38, 0xF6, 0xCA]), 0x1000)
        self.assertEqual(row.op, "adox")
        machine.step(row)
        self.assertEqual(machine.regs[1], 0)
        self.assertTrue(machine.of)
        self.assertTrue(machine.cf)

    def test_adcx_64_bit(self):
        machine = make()
        machine.regs[1] = 0xFFFFFFFFFFFFFFFF
        machine.regs[2] = 2
        machine.cf = False
        row = target.decode(
            window([0x66, 0x48, 0x0F, 0x38, 0xF6, 0xCA]), 0x1000)
        machine.step(row)
        self.assertEqual(machine.regs[1], 1)
        self.assertTrue(machine.cf)

if __name__ == "__main__":
    unittest.main()
