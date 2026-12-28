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
    machine.k = [0] * 8
    machine.pkru = 0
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

class VpopcntdTests(unittest.TestCase):
    def test_lane_popcounts(self):
        machine = make()
        machine.xmm[1] = pack([0xFF, 0x0F, 0x81, 0] + [0] * 12, 1)
        row = target.decode(window([0x62, 0xF2, 0x7D, 0x08, 0x54, 0xC1]), 0x1000)
        self.assertEqual(row.op, "vpopcntb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1)[:4], [8, 4, 2, 0])
        machine.xmm[1] = pack([0xFFFFFFFF, 0x80000001, 0, 7], 4)
        row = target.decode(window([0x62, 0xF2, 0x7D, 0x08, 0x55, 0xC1]), 0x1000)
        self.assertEqual(row.op, "vpopcntd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 4), [32, 2, 0, 3])
        machine.xmm[1] = pack([0xFFFF, 0x00FF] + [0] * 6, 2)
        row = target.decode(window([0x62, 0xF2, 0xFD, 0x08, 0x54, 0xC1]), 0x1000)
        self.assertEqual(row.op, "vpopcntw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2)[:2], [16, 8])
        machine.xmm[1] = pack([(1 << 64) - 1, 0x8000000000000001], 8)
        row = target.decode(window([0x62, 0xF2, 0xFD, 0x08, 0x55, 0xC1]), 0x1000)
        self.assertEqual(row.op, "vpopcntq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 8), [64, 2])

if __name__ == "__main__":
    unittest.main()
