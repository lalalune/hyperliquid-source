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

class Vcvt5bTests(unittest.TestCase):
    def test_vcvtdq2ps(self):
        machine = make()
        machine.xmm[2] = pack([1, 0xFFFFFFFE, 3, 0], 4)
        row = target.decode(window([0xC5, 0xF8, 0x5B, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vcvtdq2ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(1.0), f32(-2.0), f32(3.0), f32(0.0)])
    def test_vcvtps2dq_rounds_and_saturates_to_indefinite(self):
        machine = make()
        machine.xmm[2] = pack([f32(1.5), f32(2.5), f32(-1.5), f32(1e10)], 4)
        row = target.decode(window([0xC5, 0xF9, 0x5B, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vcvtps2dq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [2, 2, 0xFFFFFFFE, 0x80000000])
        row = target.decode(window([0xC5, 0xFA, 0x5B, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vcvttps2dq")
        machine.xmm[2] = pack([f32(1.9), f32(-1.9), f32(0.5), f32(-0.5)], 4)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [1, 0xFFFFFFFF, 0, 0])

if __name__ == "__main__":
    unittest.main()
