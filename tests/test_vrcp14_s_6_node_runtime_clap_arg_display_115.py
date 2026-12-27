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

class Mem:
    def __init__(self, store=None):
        self.store = dict(store) if store else dict()
    def write(self, addr, count, value):
        self.store[addr] = value & ((1 << (8 * count)) - 1)
    def read(self, addr, count):
        return self.store.get(addr, 0) & ((1 << (8 * count)) - 1)
    def bytes_at(self, addr, count):
        return self.read(addr, count).to_bytes(count, "little")

class Vrcp14Tests(unittest.TestCase):
    def test_vrcp14ps_and_pd(self):
        machine = make()
        machine.xmm[2] = pack([f32(4.0), f32(0.25), f32(1.0), f32(-2.0)], 4)
        row = target.decode(window([0x62, 0xF2, 0x7D, 0x08, 0x4C, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vrcp14ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(0.25), f32(4.0), f32(1.0), f32(-0.5)])
        machine.xmm[2] = pack([f64(8.0), f64(-0.5)], 8)
        row = target.decode(window([0x62, 0xF2, 0xFD, 0x08, 0x4C, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vrcp14pd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [f64(0.125), f64(-2.0)])
    def test_vrsqrt14ps_and_scalar_forms(self):
        machine = make()
        machine.xmm[2] = pack([f32(4.0), f32(16.0), f32(1.0), f32(0.25)], 4)
        row = target.decode(window([0x62, 0xF2, 0x7D, 0x08, 0x4E, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vrsqrt14ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(0.5), f32(0.25), f32(1.0), f32(2.0)])
        machine.xmm[2] = pack([f32(9.0), f32(7.0), f32(7.0), f32(7.0)], 4)
        machine.xmm[3] = pack([f32(2.0), f32(0.0), f32(0.0), f32(0.0)], 4)
        row = target.decode(window([0x62, 0xF2, 0x6D, 0x08, 0x4D, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vrcp14ss")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(0.5), f32(7.0), f32(7.0), f32(7.0)])
        machine.xmm[2] = pack([f64(9.0), f64(7.0)], 8)
        machine.xmm[3] = pack([f64(16.0), f64(0.0)], 8)
        row = target.decode(window([0x62, 0xF2, 0xED, 0x08, 0x4F, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vrsqrt14sd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [f64(0.25), f64(7.0)])

if __name__ == "__main__":
    unittest.main()
