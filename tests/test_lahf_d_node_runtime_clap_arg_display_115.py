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

class LahfSahfTests(unittest.TestCase):
    def test_decode_and_execute(self):
        row = target.decode(window([0x9F]), 0x1000)
        self.assertEqual(row.op, "lahf")
        machine = make()
        machine.sf = machine.pf = machine.cf = True
        machine.regs[target.RAX] = 0x1234
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX], 0x8734)
        machine.sf = machine.zf = machine.pf = machine.cf = False
        machine.regs[target.RAX] = 0x4600
        machine.step(target.decode(window([0x9E]), 0x1000))
        self.assertTrue(machine.zf and machine.pf)
        self.assertFalse(machine.sf or machine.cf)
if __name__ == "__main__":
    unittest.main()
