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

class Pshufhw70Tests(unittest.TestCase):
    def test_pshufhw(self):
        machine = make()
        machine.xmm[2] = pack([10, 11, 12, 13, 14, 15, 16, 17], 2)
        row = target.decode(
            window([0xF3, 0x0F, 0x70, 0xCA, 0x1B]), 0x1000)
        self.assertEqual(row.op, "pshufhw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [10, 11, 12, 13, 17, 16, 15, 14])

    def test_movsldup(self):
        machine = make()
        machine.xmm[2] = pack([1, 2, 3, 4], 4)
        row = target.decode(window([0xF3, 0x0F, 0x12, 0xCA]), 0x1000)
        self.assertEqual(row.op, "movsldup")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [1, 1, 3, 3])

if __name__ == "__main__":
    unittest.main()
