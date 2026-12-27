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
            for shift in range(0, 8 * 32, 8 * size)]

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

class X87TrigTests(unittest.TestCase):
    def test_fptan_pushes_one_and_fpatan_pops(self):
        machine = make()
        machine.x87 = [0.0]
        row = target.decode(window([0xD9, 0xF2]), 0x1000)
        self.assertEqual(row.op, "fptan")
        machine.step(row)
        self.assertEqual(machine.x87, [1.0, 0.0])
        machine.x87 = [1.0, 1.0]
        machine.step(target.decode(window([0xD9, 0xF3]), 0x1000))
        self.assertEqual(machine.x87, [math.pi / 4])
    def test_fyl2x_and_fyl2xp1(self):
        machine = make()
        machine.x87 = [8.0, 2.0]
        machine.step(target.decode(window([0xD9, 0xF1]), 0x1000))
        self.assertEqual(machine.x87, [6.0])
        machine.x87 = [1.0, 3.0]
        machine.step(target.decode(window([0xD9, 0xF9]), 0x1000))
        self.assertEqual(machine.x87, [3.0])
    def test_fbld_negative_and_fbstp_pops(self):
        machine = make()
        machine.memory = Mem({0x2000: (0x80 << 72) | 0x012345})
        machine.regs[0] = 0x2000
        machine.x87 = [7.0]
        row = target.decode(window([0xDF, 0x20]), 0x1000)
        self.assertEqual(row.op, "fbld")
        machine.step(row)
        self.assertEqual(machine.x87, [-12345.0, 7.0])
        machine.regs[0] = 0x3000
        machine.x87 = [12345.0, 7.0]
        machine.step(target.decode(window([0xDF, 0x30]), 0x1000))
        self.assertEqual(machine.memory.store[0x3000], 0x012345)
        self.assertEqual(machine.x87, [7.0])

if __name__ == "__main__":
    unittest.main()
