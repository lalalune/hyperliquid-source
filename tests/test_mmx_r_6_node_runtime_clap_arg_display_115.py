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

class MmxTests(unittest.TestCase):
    def test_movqmm_roundtrip_and_emms(self):
        machine = make()
        machine.memory = Mem({0x2000: 0x0123456789ABCDEF})
        machine.regs[0] = 0x2000
        row = target.decode(window([0x0F, 0x6F, 0x08]), 0x1000)
        self.assertEqual(row.op, "movqmm")
        machine.step(row)
        self.assertEqual(machine.mm[1], 0x0123456789ABCDEF)
        machine.regs[0] = 0x3000
        machine.step(target.decode(window([0x0F, 0x7F, 0x08]), 0x1000))
        self.assertEqual(machine.memory.store[0x3000], 0x0123456789ABCDEF)
        machine.step(target.decode(window([0x0F, 0x77]), 0x1000))
    def test_maskmovq(self):
        machine = make()
        machine.memory = Mem()
        machine.mm = [0] * 8
        machine.mm[1] = pack([0x41, 0x42, 0x43] + [0] * 5, 1)
        machine.mm[2] = pack([0x80, 0, 0x80] + [0] * 5, 1)
        machine.regs[7] = 0x3000
        machine.step(target.decode(window([0x0F, 0xF7, 0xCA]), 0x1000))
        self.assertEqual(machine.memory.store.get(0x3000), 0x41)
        self.assertNotIn(0x3001, machine.memory.store)
        self.assertEqual(machine.memory.store.get(0x3002), 0x43)

if __name__ == "__main__":
    unittest.main()
