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

class VpscatterTests(unittest.TestCase):
    def test_masked_scatter(self):
        machine = make()
        machine.regs[3] = 0x2000
        machine.xmm[1] = pack([111, 222, 333, 444], 4)
        machine.xmm[3] = pack([3, 2, 1, 0], 4)
        machine.k[2] = 0b0101
        row = target.decode(
            window([0x62, 0xF2, 0x7D, 0x0A, 0xA0, 0x0C, 0x9B]), 0x1000)
        self.assertEqual(row.op, "vpscatterdd")
        machine.step(row)
        self.assertEqual(machine.memory.read(0x200C, 4), 111)
        self.assertEqual(machine.memory.read(0x2008, 4), 0)
        self.assertEqual(machine.memory.read(0x2004, 4), 333)
        self.assertEqual(machine.memory.read(0x2000, 4), 0)
        self.assertEqual(machine.k[2], 0)
        machine.xmm[1] = pack([1000, 2000], 8)
        machine.xmm[3] = pack([0, 1], 8)
        machine.k[2] = 0b11
        row = target.decode(
            window([0x62, 0xF2, 0xFD, 0x0A, 0xA1, 0x0C, 0xDB]), 0x1000)
        self.assertEqual(row.op, "vpscatterqq")
        machine.step(row)
        self.assertEqual(machine.memory.read(0x2000, 8), 1000)
        self.assertEqual(machine.memory.read(0x2008, 8), 2000)

if __name__ == "__main__":
    unittest.main()
