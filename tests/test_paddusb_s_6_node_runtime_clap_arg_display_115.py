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

class PaddusbTests(unittest.TestCase):
    def test_saturation_bounds(self):
        machine = make()
        machine.xmm[0] = pack([200, 10, 255, 0] + [0] * 12, 1)
        machine.xmm[1] = pack([100, 20, 1, 1] + [0] * 12, 1)
        row = target.decode(window([0x66, 0x0F, 0xDC, 0xC1]), 0x1000)
        self.assertEqual(row.op, "paddusb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1)[:4], [255, 30, 255, 1])
        machine.xmm[0] = pack([10, 200, 0, 255] + [0] * 12, 1)
        machine.xmm[1] = pack([20, 100, 1, 1] + [0] * 12, 1)
        row = target.decode(window([0x66, 0x0F, 0xD8, 0xC1]), 0x1000)
        self.assertEqual(row.op, "psubusb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1)[:4], [0, 100, 0, 254])
        machine.xmm[0] = pack([100, 0x9C, 127, 0x80] + [0] * 12, 1)
        machine.xmm[1] = pack([100, 0x9C, 1, 0xFF] + [0] * 12, 1)
        row = target.decode(window([0x66, 0x0F, 0xEC, 0xC1]), 0x1000)
        self.assertEqual(row.op, "paddsb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1)[:4], [127, 0x80, 127, 0x81])
        machine.xmm[0] = pack([60000, 10] + [0] * 6, 2)
        machine.xmm[1] = pack([10000, 20] + [0] * 6, 2)
        row = target.decode(window([0x66, 0x0F, 0xDD, 0xC1]), 0x1000)
        self.assertEqual(row.op, "paddusw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2)[:2], [65535, 30])
        machine.xmm[0] = pack([0x7FFF, 0x8000] + [0] * 6, 2)
        machine.xmm[1] = pack([1, 0xFFFF] + [0] * 6, 2)
        row = target.decode(window([0x66, 0x0F, 0xE9, 0xC1]), 0x1000)
        self.assertEqual(row.op, "psubsw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2)[:2], [0x7FFE, 0x8001])

if __name__ == "__main__":
    unittest.main()
