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

class Permt2Tests(unittest.TestCase):
    def test_vpermt2d_indices_in_dest(self):
        machine = make()
        machine.xmm[1] = pack([0, 5, 2, 7], 4)
        machine.xmm[2] = pack([10, 11, 12, 13], 4)
        machine.xmm[3] = pack([20, 21, 22, 23], 4)
        row = target.decode(window([0x62, 0xF2, 0x6D, 0x08, 0x7E, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpermt2d")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [10, 21, 12, 23])
    def test_vpermi2d_indices_in_vvvv(self):
        machine = make()
        machine.xmm[1] = pack([10, 11, 12, 13], 4)
        machine.xmm[2] = pack([4, 1, 6, 3], 4)
        machine.xmm[3] = pack([20, 21, 22, 23], 4)
        row = target.decode(window([0x62, 0xF2, 0x6D, 0x08, 0x76, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpermi2d")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [20, 11, 22, 13])
    def test_qword_and_ps_forms(self):
        machine = make()
        machine.xmm[1] = pack([1, 2], 8)
        machine.xmm[2] = pack([10, 11], 8)
        machine.xmm[3] = pack([20, 21], 8)
        row = target.decode(window([0x62, 0xF2, 0xED, 0x08, 0x7E, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpermt2q")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [11, 20])
        machine.xmm[1] = pack([3, 0, 0, 0], 4)
        machine.xmm[2] = pack([f32(1.0), f32(2.0), f32(3.0), f32(4.0)], 4)
        machine.xmm[3] = pack([f32(5.0)] * 4, 4)
        row = target.decode(window([0x62, 0xF2, 0x6D, 0x08, 0x7F, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpermt2ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[0], f32(4.0))

if __name__ == "__main__":
    unittest.main()
