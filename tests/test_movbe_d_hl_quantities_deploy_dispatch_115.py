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

class MovbeTests(unittest.TestCase):
    def test_decode_and_execute(self):
        row = target.decode(window([0x48, 0x0F, 0x38, 0xF0, 0x03]), 0x1000)
        self.assertEqual((row.op, row.width), ("movbe", 8))
        machine = make_mem()
        machine.regs[target.RBX] = target.HEAP_BASE
        machine.memory.put_bytes(target.HEAP_BASE, bytes(range(1, 9)))
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX], 0x0102030405060708)
        machine.regs[target.RAX] = 0x1122334455667788
        machine.step(target.decode(window([0x48, 0x0F, 0x38, 0xF1, 0x03]), 0x1000))
        self.assertEqual(machine.memory.bytes_at(target.HEAP_BASE, 8),
                         bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]))
    def test_register_operand_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x48, 0x0F, 0x38, 0xF0, 0xC3]), 0x1000)
if __name__ == "__main__":
    unittest.main()
