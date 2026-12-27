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

class IfmaTests(unittest.TestCase):
    def test_vpmadd52luq_low_product(self):
        machine = make()
        machine.xmm[1] = pack([10, 0], 8)
        machine.xmm[2] = pack([3, (1 << 52) - 1], 8)
        machine.xmm[3] = pack([4, 2], 8)
        row = target.decode(window([0x62, 0xF2, 0xED, 0x08, 0xB4, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpmadd52luq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8),
                         [22, ((1 << 52) - 2) & ((1 << 52) - 1)])
    def test_vpmadd52huq_high_product(self):
        machine = make()
        machine.xmm[1] = pack([5, 0], 8)
        machine.xmm[2] = pack([(1 << 52) - 1, 1 << 51], 8)
        machine.xmm[3] = pack([(1 << 52) - 1, 2], 8)
        row = target.decode(window([0x62, 0xF2, 0xED, 0x08, 0xB5, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpmadd52huq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8)[0],
                         5 + (((1 << 52) - 1) ** 2 >> 52))
        self.assertEqual(lanes(machine.xmm[1], 8)[1], 1)

if __name__ == "__main__":
    unittest.main()
