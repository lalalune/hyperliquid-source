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

class FcmovTests(unittest.TestCase):
    def test_fcmovb_taken_and_fcmovne_not_taken(self):
        machine = make()
        machine.x87 = [1.0, 2.0]
        machine.cf = True
        row = target.decode(window([0xDA, 0xC1]), 0x1000)
        self.assertEqual(row.op, "fcmovb")
        machine.step(row)
        self.assertEqual(machine.x87, [2.0, 2.0])
        machine.x87 = [1.0, 2.0]
        machine.zf = True
        machine.step(target.decode(window([0xDB, 0xC9]), 0x1000))
        self.assertEqual(machine.x87, [1.0, 2.0])
        machine.zf = False
        machine.step(target.decode(window([0xDB, 0xC9]), 0x1000))
        self.assertEqual(machine.x87, [2.0, 2.0])
    def test_fcomi_less_and_fucomip_greater_pops(self):
        machine = make()
        machine.x87 = [1.0, 2.0]
        row = target.decode(window([0xDB, 0xF1]), 0x1000)
        self.assertEqual(row.op, "fcomi")
        machine.step(row)
        self.assertEqual((machine.zf, machine.pf, machine.cf), (False, False, True))
        self.assertEqual(machine.x87, [1.0, 2.0])
        machine.x87 = [3.0, 2.0]
        machine.step(target.decode(window([0xDF, 0xE9]), 0x1000))
        self.assertEqual((machine.zf, machine.pf, machine.cf), (False, False, False))
        self.assertEqual(machine.x87, [2.0])
    def test_fucomi_unordered_and_fcomip_equal(self):
        machine = make()
        machine.x87 = [math.nan, 1.0]
        machine.step(target.decode(window([0xDB, 0xE9]), 0x1000))
        self.assertEqual((machine.zf, machine.pf, machine.cf), (True, True, True))
        machine.x87 = [2.0, 2.0]
        machine.step(target.decode(window([0xDF, 0xF1]), 0x1000))
        self.assertEqual((machine.zf, machine.pf, machine.cf), (True, False, False))
        self.assertEqual(machine.x87, [2.0])

if __name__ == "__main__":
    unittest.main()
