import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re007_oracle_dispatch_115 as target  # noqa: E402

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

class MovsxdTests(unittest.TestCase):
    def test_r32_form_zero_extends(self):
        row = target.decode(window([0x63, 0xC3]), 0x1000)
        self.assertEqual((row.op, row.width), ("movsxd", 4))
        machine = make()
        machine.regs[target.RBX] = 0x1234567880000000
        machine.regs[target.RAX] = 0xFFFFFFFFFFFFFFFF
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX], 0x80000000)

    def test_r16_form_keeps_upper_bits(self):
        row = target.decode(window([0x66, 0x63, 0xC3]), 0x1000)
        self.assertEqual((row.op, row.width), ("movsxd", 2))
        machine = make()
        machine.regs[target.RBX] = 0x8001
        machine.regs[target.RAX] = 0x1122334455667788
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX], 0x1122334455668001)

    def test_r64_form_still_sign_extends(self):
        row = target.decode(window([0x48, 0x63, 0xC3]), 0x1000)
        self.assertEqual((row.op, row.width), ("movsxd", 8))
        machine = make()
        machine.regs[target.RBX] = 0x80000000
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX], 0xFFFFFFFF80000000)

    def test_memory_source(self):
        machine = make_mem()
        machine.memory.write(target.HEAP_BASE, 4, 0xFFFFFFFE)
        machine.regs[target.RBX] = target.HEAP_BASE
        machine.step(target.decode(window([0x63, 0x03]), 0x1000))
        self.assertEqual(machine.regs[target.RAX], 0xFFFFFFFE)

if __name__ == "__main__":
    unittest.main()
