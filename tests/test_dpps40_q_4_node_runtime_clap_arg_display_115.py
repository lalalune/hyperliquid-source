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

class Dpps40Tests(unittest.TestCase):
    def test_dpps(self):
        machine = make()
        machine.xmm[1] = pack([f32(1.0), f32(2.0), f32(3.0), f32(4.0)], 4)
        machine.xmm[2] = pack([f32(5.0), f32(6.0), f32(7.0), f32(8.0)], 4)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x40, 0xCA, 0xF1]), 0x1000)
        self.assertEqual(row.op, "dpps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(70.0), 0, 0, 0])

    def test_blendps_and_pblendw(self):
        machine = make()
        machine.xmm[1] = pack([1, 2, 3, 4], 4)
        machine.xmm[2] = pack([10, 20, 30, 40], 4)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x0C, 0xCA, 0x05]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [10, 2, 30, 4])
        machine.xmm[1] = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        machine.xmm[2] = pack([10, 20, 30, 40, 50, 60, 70, 80], 2)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x0E, 0xCA, 0xAA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [1, 20, 3, 40, 5, 60, 7, 80])

if __name__ == "__main__":
    unittest.main()
