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

class PmuldqTests(unittest.TestCase):
    def test_packed_min_max_family(self):
        machine = make()
        machine.xmm[0] = pack([0xFFFFFFFD, 0, 5, 0], 4)
        machine.xmm[1] = pack([4, 0, 0xFFFFFFFE, 0], 4)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x28, 0xC1]), 0x1000)
        self.assertEqual(row.op, "pmuldq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 8),
                         [0xFFFFFFFFFFFFFFF4, 0xFFFFFFFFFFFFFFF6])
        machine.xmm[0] = pack([0xFFFFFFFD, 70000, 5, 0], 4)
        machine.xmm[1] = pack([1, 2, 3, 4], 4)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x2B, 0xC1]), 0x1000)
        self.assertEqual(row.op, "packusdw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2),
                         [0, 0xFFFF, 5, 0, 1, 2, 3, 4])
        machine.xmm[0] = pack([0x80, 5] + [0] * 14, 1)
        machine.xmm[1] = pack([1, 0xFF] + [0] * 14, 1)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x38, 0xC1]), 0x1000)
        self.assertEqual(row.op, "pminsb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1)[:2], [0x80, 0xFF])
        row = target.decode(window([0x66, 0x0F, 0x38, 0x3C, 0xC1]), 0x1000)
        self.assertEqual(row.op, "pmaxsb")
        machine.xmm[0] = pack([0x80, 5] + [0] * 14, 1)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1)[:2], [1, 5])
        machine.regs[3] = 0x2000
        machine.memory.write(0x2000, 16, 0x0123456789ABCDEF)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x2A, 0x03]), 0x1000)
        self.assertEqual(row.op, "movntdqa")
        machine.step(row)
        self.assertEqual(machine.xmm[0], 0x0123456789ABCDEF)

if __name__ == "__main__":
    unittest.main()
