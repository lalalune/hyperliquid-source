import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import prune_user_states_115 as target  # noqa: E402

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

class RdtscTests(unittest.TestCase):
    def test_rdtsc_advances(self):
        machine = make()
        machine.regs[0] = machine.regs[2] = 0xDEADBEEF
        row = target.decode(window([0x0F, 0x31]), 0x1000)
        self.assertEqual(row.op, "rdtsc")
        machine.step(row)
        first = machine.regs[0] | machine.regs[2] << 32
        machine.step(target.decode(window([0x0F, 0x31]), 0x1000))
        second = machine.regs[0] | machine.regs[2] << 32
        self.assertEqual(second, first + 1)

    def test_rdtscp_zeroes_aux(self):
        machine = make()
        machine.regs[1] = 0xDEADBEEF
        row = target.decode(window([0x0F, 0x01, 0xF9]), 0x1000)
        self.assertEqual(row.op, "rdtscp")
        machine.step(row)
        self.assertEqual(machine.regs[1], 0)

if __name__ == "__main__":
    unittest.main()
