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

class StringTests(unittest.TestCase):
    def stub(self):
        machine = make()
        machine.memory = Mem({0x2000: 0x41, 0x2001: 0x42, 0x2002: 0x43})
        machine.regs[6] = 0x2000
        machine.regs[7] = 0x3000
        machine.regs[1] = 3
        return machine
    def test_rep_movsb(self):
        machine = self.stub()
        row = target.decode(window([0xF3, 0xA4]), 0x1000)
        self.assertEqual(row.op, "movs")
        machine.step(row)
        self.assertEqual([machine.memory.store[0x3000 + i] for i in range(3)],
                         [0x41, 0x42, 0x43])
        self.assertEqual(machine.regs[1], 0)
        self.assertEqual(machine.regs[6], 0x2003)
    def test_repne_scasb_stops_on_match(self):
        machine = self.stub()
        machine.regs[7] = 0x2000
        machine.regs[0] = 0x42
        machine.step(target.decode(window([0xF2, 0xAE]), 0x1000))
        self.assertTrue(machine.zf)
        self.assertEqual(machine.regs[7], 0x2002)
        self.assertEqual(machine.regs[1], 1)
    def test_stosb_and_lodsb(self):
        machine = self.stub()
        machine.regs[0] = 0x5A
        machine.step(target.decode(window([0xAA]), 0x1000))
        self.assertEqual(machine.memory.store[0x3000], 0x5A)
        machine.step(target.decode(window([0xAC]), 0x1000))
        self.assertEqual(machine.regs[0] & 0xFF, 0x41)

if __name__ == "__main__":
    unittest.main()
