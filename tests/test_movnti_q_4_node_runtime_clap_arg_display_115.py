import math, pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target  # noqa: E402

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

class MovntiTests(unittest.TestCase):
    def test_store_and_flush_decode(self):
        machine = make_mem()
        machine.regs[target.RAX] = target.STACK_TOP - 16
        machine.regs[1] = 0xDEADBEEF
        row = target.decode(window([0x0F, 0xC3, 0x08]), 0x1000)
        self.assertEqual(row.op, "movnti")
        machine.step(row)
        self.assertEqual(machine.memory.read(target.STACK_TOP - 16, 4), 0xDEADBEEF)
        machine.step(target.decode(window([0x0F, 0xAE, 0x38]), 0x1000))
        machine.step(target.decode(window([0x66, 0x0F, 0xAE, 0x30]), 0x1000))
        self.assertEqual(machine.memory.read(target.STACK_TOP - 16, 4), 0xDEADBEEF)

if __name__ == "__main__":
    unittest.main()
