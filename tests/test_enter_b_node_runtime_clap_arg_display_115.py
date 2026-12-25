import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target  # noqa: E402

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

class EnterLeaveTests(unittest.TestCase):
    def test_decode_and_execute(self):
        row = target.decode(window([0xC8, 0x20, 0x00, 0x00]), 0x1000)
        self.assertEqual((row.op, row.a, row.b), ("enter", ("i", 0x20), ("i", 0)))
        machine = make_mem()
        machine.regs[target.RBP] = 0xDEAD
        machine.step(row)
        self.assertEqual(machine.regs[target.RBP], target.STACK_TOP - 8)
        self.assertEqual(machine.regs[target.RSP], target.STACK_TOP - 8 - 0x20)
        self.assertEqual(machine.memory.read(machine.regs[target.RBP], 8), 0xDEAD)
        machine.step(target.decode(window([0xC9]), 0x1000))
        self.assertEqual(machine.regs[target.RBP], 0xDEAD)
        self.assertEqual(machine.regs[target.RSP], target.STACK_TOP)
    def test_nested_level_refused(self):
        machine = make_mem()
        with self.assertRaises(target.Halt):
            machine.step(target.decode(window([0xC8, 0x00, 0x00, 0x01]), 0x1000))
if __name__ == "__main__":
    unittest.main()
