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

class F16cTests(unittest.TestCase):
    def test_vcvtph2ps_four_halves(self):
        machine = make()
        machine.xmm[3] = pack([0x3C00, 0xC000, 0x3800, 0x7C00], 2)
        row = target.decode(window([0xC4, 0xE2, 0x79, 0x13, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vcvtph2ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(1.0), f32(-2.0), f32(0.5), f32(math.inf)])
    def test_vcvtps2ph_nearest_and_memory_dest(self):
        machine = make()
        machine.memory = Mem()
        machine.regs[0] = 0x2000
        machine.xmm[1] = pack([f32(1.5), f32(-0.25), f32(65504.0), f32(0.0)], 4)
        row = target.decode(window([0xC4, 0xE3, 0x79, 0x1D, 0xC8, 0x00]), 0x1000)
        self.assertEqual(row.op, "vcvtps2ph")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2)[:4],
                         [0x3E00, 0xB400, 0x7BFF, 0x0000])
        self.assertEqual(lanes(machine.xmm[0], 4)[2:], [0, 0])
        row = target.decode(window([0xC4, 0xE3, 0x79, 0x1D, 0x08, 0x00]), 0x1000)
        machine.step(row)
        self.assertEqual(machine.memory.store[0x2000],
                         pack([0x3E00, 0xB400, 0x7BFF, 0x0000], 2))
    def test_vcvtps2ph_truncate_vs_nearest(self):
        machine = make()
        machine.xmm[1] = pack([f32(1.1), f32(-1.1), f32(1.0), f32(0.0)], 4)
        row = target.decode(window([0xC4, 0xE3, 0x79, 0x1D, 0xC8, 0x03]), 0x1000)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2)[:2], [0x3C65, 0xBC65])
        row = target.decode(window([0xC4, 0xE3, 0x79, 0x1D, 0xC8, 0x00]), 0x1000)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2)[:2], [0x3C66, 0xBC66])

if __name__ == "__main__":
    unittest.main()
