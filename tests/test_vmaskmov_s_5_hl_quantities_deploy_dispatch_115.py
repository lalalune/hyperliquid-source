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

class VmaskmovTests(unittest.TestCase):
    def test_vmaskmovps_load_zeroes_unselected(self):
        machine = make()
        machine.regs[0] = 0x1000
        machine.memory = Mem({0x1000: 11, 0x1004: 22,
                              0x1008: 33, 0x100C: 44})
        machine.xmm[2] = pack([0x80000000, 0, 0x80000000, 0], 4)
        row = target.decode(window([0xC4, 0xE2, 0x69, 0x2C, 0x08]), 0x1000)
        self.assertEqual(row.op, "vmaskmovps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [11, 0, 33, 0])
    def test_vmaskmovps_store_keeps_unselected(self):
        machine = make()
        machine.regs[0] = 0x1000
        machine.memory = Mem({0x1000: 11, 0x1004: 22,
                              0x1008: 33, 0x100C: 44})
        machine.xmm[1] = pack([101, 202, 303, 404], 4)
        machine.xmm[2] = pack([0, 0x80000000, 0, 0x80000000], 4)
        row = target.decode(window([0xC4, 0xE2, 0x69, 0x2E, 0x08]), 0x1000)
        machine.step(row)
        self.assertEqual(machine.memory.store,
                         {0x1000: 11, 0x1004: 202, 0x1008: 33, 0x100C: 404})

if __name__ == "__main__":
    unittest.main()
