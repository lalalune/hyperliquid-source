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

class LoopTests(unittest.TestCase):
    def test_decode_and_execute(self):
        row = target.decode(window([0xE2, 0xFE]), 0x1000)
        self.assertEqual((row.op, row.target), ("loop", 0x1000))
        machine = make()
        machine.regs[target.RCX] = 2
        self.assertEqual(machine.step(row), 0x1000)
        self.assertEqual(machine.step(target.decode(window([0xE2, 0xFE]), 0x1000)), 0x1002)
        machine.regs[target.RCX] = 0
        self.assertEqual(machine.step(target.decode(window([0xE3, 0x00]), 0x1000)), 0x1002)
        machine.regs[target.RCX] = 3
        machine.zf = True
        self.assertEqual(machine.step(target.decode(window([0xE1, 0xFE]), 0x1000)), 0x1000)
        machine.zf = False
        machine.regs[target.RCX] = 3
        self.assertEqual(machine.step(target.decode(window([0xE0, 0xFE]), 0x1000)), 0x1000)
if __name__ == "__main__":
    unittest.main()
