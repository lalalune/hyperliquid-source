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

class XlatTests(unittest.TestCase):
    def test_decode_and_execute(self):
        row = target.decode(window([0xD7]), 0x1000)
        self.assertEqual(row.op, "xlat")
        machine = make_mem()
        machine.regs[target.RBX] = target.HEAP_BASE
        machine.memory.put_bytes(target.HEAP_BASE, bytes([0x10, 0x20, 0x30, 0x40]))
        machine.regs[target.RAX] = 0x123402
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX], 0x123430)
if __name__ == "__main__":
    unittest.main()
