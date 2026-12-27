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

class VpdpbssdTests(unittest.TestCase):
    def test_byte_dot_products(self):
        machine = make()
        machine.xmm[1] = pack([10, 0, 0, 0], 4)
        machine.xmm[2] = pack([0xFF, 2, 3, 4] + [0] * 12, 1)
        machine.xmm[3] = pack([2, 2, 2, 2] + [0] * 12, 1)
        row = target.decode(window([0xC4, 0xE2, 0x6B, 0x50, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpdpbssd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[0], 10 + (-1 * 2 + 2 * 2 + 3 * 2 + 4 * 2))
        machine.xmm[1] = pack([0x7FFFFFFF, 0, 0, 0], 4)
        machine.xmm[2] = pack([0x7F] * 4 + [0] * 12, 1)
        machine.xmm[3] = pack([0x7F] * 4 + [0] * 12, 1)
        row = target.decode(window([0xC4, 0xE2, 0x6B, 0x51, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpdpbssds")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[0], 0x7FFFFFFF)
        machine.xmm[1] = 0
        machine.xmm[2] = pack([0xFF, 1, 0, 0] + [0] * 12, 1)
        machine.xmm[3] = pack([2, 3, 0, 0] + [0] * 12, 1)
        row = target.decode(window([0xC4, 0xE2, 0x6A, 0x50, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpdpbsud")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[0], -2 + 3)

if __name__ == "__main__":
    unittest.main()
