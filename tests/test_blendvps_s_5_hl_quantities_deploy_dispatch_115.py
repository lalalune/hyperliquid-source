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

class BlendvpsTests(unittest.TestCase):
    def test_sign_bit_selection(self):
        machine = make()
        machine.xmm[0] = pack([0x80000000, 0, 0xFFFFFFFF, 0x7FFFFFFF], 4)
        machine.xmm[1] = pack([1, 2, 3, 4], 4)
        machine.xmm[2] = pack([10, 20, 30, 40], 4)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x14, 0xCA]), 0x1000)
        self.assertEqual(row.op, "blendvps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [10, 2, 30, 4])
        machine.xmm[0] = pack([0x80, 0x7F, 0xFF, 0] + [0] * 12, 1)
        machine.xmm[1] = pack([1, 2, 3, 4] + [0] * 12, 1)
        machine.xmm[2] = pack([10, 20, 30, 40] + [0] * 12, 1)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x10, 0xCA]), 0x1000)
        self.assertEqual(row.op, "pblendvb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:4], [10, 2, 30, 4])
        machine.xmm[0] = pack([1 << 63, 0], 8)
        machine.xmm[1] = pack([1, 2], 8)
        machine.xmm[2] = pack([10, 20], 8)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x15, 0xCA]), 0x1000)
        self.assertEqual(row.op, "blendvpd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [10, 2])

if __name__ == "__main__":
    unittest.main()
