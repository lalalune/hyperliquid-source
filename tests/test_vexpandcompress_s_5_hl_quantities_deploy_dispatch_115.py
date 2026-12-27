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

class VexpandcompressTests(unittest.TestCase):
    def test_expand_and_compress(self):
        machine = make()
        machine.k[1] = 0xA
        machine.xmm[1] = pack([1, 2, 3, 4], 4)
        machine.xmm[3] = pack([100, 101, 102, 103], 4)
        row = target.decode(window([0x62, 0xF2, 0x7D, 0x09, 0x88, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vexpandps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [1, 100, 3, 101])
        row = target.decode(window([0x62, 0xF2, 0x7D, 0x09, 0x8A, 0xD9]), 0x1000)
        self.assertEqual(row.op, "vcompressps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [101, 103, 0, 0])
        machine.regs[0] = 0x2000
        machine.k[1] = 0x1
        machine.xmm[3] = pack([77, 78], 8)
        row = target.decode(window([0x62, 0xF2, 0xFD, 0x09, 0x8A, 0x18]), 0x1000)
        self.assertEqual(row.op, "vcompresspd")
        machine.step(row)
        self.assertEqual(machine.memory.read(0x2000, 8), 77)
        self.assertEqual(machine.memory.read(0x2008, 8), 0)

if __name__ == "__main__":
    unittest.main()
