import math, pathlib, struct, sys, unittest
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

def lanes(value, size):
    return [(value >> shift) & ((1 << (8 * size)) - 1)
            for shift in range(0, 128, 8 * size)]

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

def f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]

def f64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]

class RdtscTests(unittest.TestCase):
    def test_counter_advances(self):
        machine = make()
        row = target.decode(window([0x0F, 0x31]), 0x1000)
        self.assertEqual(row.op, "rdtsc")
        machine.step(row)
        first = machine.regs[target.RAX]
        machine.step(target.decode(window([0x0F, 0x01, 0xF9]), 0x1000))
        self.assertGreater(machine.regs[target.RAX], first)
        self.assertEqual(machine.regs[target.RCX], 0)
    def test_xgetbv_default(self):
        machine = make()
        machine.regs[target.RCX] = 0
        machine.step(target.decode(window([0x0F, 0x01, 0xD0]), 0x1000))
        self.assertEqual(machine.regs[target.RAX], 0x7)

if __name__ == "__main__":
    unittest.main()
