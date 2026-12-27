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

class PhaddwTests(unittest.TestCase):
    def test_horizontal_and_sign(self):
        machine = make()
        machine.xmm[0] = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        machine.xmm[1] = pack([10, 20, 30, 40, 50, 60, 70, 80], 2)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x01, 0xC1]), 0x1000)
        self.assertEqual(row.op, "phaddw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2),
                         [3, 7, 11, 15, 30, 70, 110, 150])
        machine.xmm[0] = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x05, 0xC1]), 0x1000)
        self.assertEqual(row.op, "phsubw")
        machine.step(row)
        self.assertEqual(
            [lane - 0x10000 if lane & 0x8000 else lane
             for lane in lanes(machine.xmm[0], 2)],
            [-1, -1, -1, -1, -10, -10, -10, -10])
        machine.xmm[0] = pack([0x7FFF, 0x7FFF] + [0] * 6, 2)
        machine.xmm[1] = pack([0x8000, 0x8000] + [0] * 6, 2)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x03, 0xC1]), 0x1000)
        self.assertEqual(row.op, "phaddsw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2)[:2], [0x7FFF, 0x8000])
        machine.xmm[0] = pack([5, 6, 7] + [0] * 13, 1)
        machine.xmm[1] = pack([1, 0xFF, 0] + [0] * 13, 1)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x08, 0xC1]), 0x1000)
        self.assertEqual(row.op, "psignb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1)[:3], [5, 0xFA, 0])
        machine.xmm[0] = pack([1, 2, 3, 4], 4)
        machine.xmm[1] = pack([10, 20, 30, 40], 4)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x02, 0xC1]), 0x1000)
        self.assertEqual(row.op, "phaddd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 4), [3, 7, 30, 70])

if __name__ == "__main__":
    unittest.main()
