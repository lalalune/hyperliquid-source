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
    machine.ymm = [0] * 16
    machine.mxcsr = 0x1F80
    machine.memory = Mem()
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

class Vfma132negTests(unittest.TestCase):
    def test_sub_and_negated_add_132(self):
        machine = make()
        machine.xmm[1] = pack([f32(2), f32(3), f32(4), f32(5)], 4)
        machine.xmm[2] = pack([f32(10)] * 4, 4)
        machine.xmm[3] = pack([f32(3)] * 4, 4)
        row = target.decode(window([0xC4, 0xE2, 0x69, 0x9A, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vfmsub132ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(-4), f32(-1), f32(2), f32(5)])
        machine.xmm[1] = pack([f64(2), f64(3)], 8)
        machine.xmm[2] = pack([f64(10), f64(10)], 8)
        machine.xmm[3] = pack([f64(3), f64(3)], 8)
        row = target.decode(window([0xC4, 0xE2, 0xE9, 0x9C, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vfnmadd132pd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [f64(4), f64(1)])
        machine.xmm[1] = pack([f32(2), 22, 33, 44], 4)
        machine.xmm[2] = pack([f32(10), 0, 0, 0], 4)
        machine.xmm[3] = pack([f32(3), 0, 0, 0], 4)
        row = target.decode(window([0xC4, 0xE2, 0x69, 0x9D, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vfnmadd132ss")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [f32(4), 22, 33, 44])

if __name__ == "__main__":
    unittest.main()
