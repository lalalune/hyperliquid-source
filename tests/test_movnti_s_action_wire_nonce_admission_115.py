import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as target  # noqa: E402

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

class MovntiTests(unittest.TestCase):
    def test_decode_and_store32(self):
        row = target.decode(window([0x0F, 0xC3, 0x0B]), 0x1000)
        self.assertEqual((row.op, row.width), ("movnti", 4))
        machine = make_mem()
        machine.regs[target.RBX] = target.HEAP_BASE
        machine.regs[target.RCX] = 0xDEADBEEF11223344
        machine.step(row)
        self.assertEqual(machine.memory.read(target.HEAP_BASE, 4), 0x11223344)

    def test_store64(self):
        row = target.decode(window([0x48, 0x0F, 0xC3, 0x0B]), 0x1000)
        self.assertEqual((row.op, row.width), ("movnti", 8))
        machine = make_mem()
        machine.regs[target.RBX] = target.HEAP_BASE
        machine.regs[target.RCX] = 0xDEADBEEF11223344
        machine.step(row)
        self.assertEqual(machine.memory.read(target.HEAP_BASE, 8), 0xDEADBEEF11223344)

    def test_register_and_prefixed_forms_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0xC3, 0xCB]), 0x1000)
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x66, 0x0F, 0xC3, 0x0B]), 0x1000)

if __name__ == "__main__":
    unittest.main()
