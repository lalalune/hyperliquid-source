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
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
    return machine

class PushfPopfTests(unittest.TestCase):
    def test_decode_and_roundtrip(self):
        row = target.decode(window([0x9C]), 0x1000)
        self.assertEqual((row.op, row.width), ("pushf", 8))
        machine = make_mem()
        machine.cf = machine.zf = machine.of = True
        machine.step(row)
        self.assertEqual(machine.regs[target.RSP], target.STACK_TOP - 8)
        self.assertEqual(machine.memory.read(machine.regs[target.RSP], 8),
                         1 | 1 << 1 | 1 << 6 | 1 << 9 | 1 << 11)
        machine.cf = machine.zf = machine.of = False
        machine.step(target.decode(window([0x9D]), 0x1000))
        self.assertTrue(machine.cf and machine.zf and machine.of)
        self.assertEqual(machine.regs[target.RSP], target.STACK_TOP)
    def test_popf_trap_flag_refused(self):
        machine = make_mem()
        machine.regs[target.RSP] -= 8
        machine.memory.write(machine.regs[target.RSP], 8, 0x100)
        with self.assertRaises(target.Halt):
            machine.step(target.decode(window([0x9D]), 0x1000))
if __name__ == "__main__":
    unittest.main()
