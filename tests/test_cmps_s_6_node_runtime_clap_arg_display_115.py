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
    machine.af = False
    machine.interrupt_flag = False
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

class CmpsTests(unittest.TestCase):
    def test_compare_and_advance(self):
        machine = make()
        machine.regs[6] = 0x2000
        machine.regs[7] = 0x3000
        machine.memory.write(0x2000, 1, 0x41)
        machine.memory.write(0x3000, 1, 0x41)
        row = target.decode(window([0xA6]), 0x1000)
        self.assertEqual(row.op, "cmps")
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertEqual(machine.regs[6], 0x2001)
        self.assertEqual(machine.regs[7], 0x3001)
    def test_repe_stops_at_mismatch(self):
        machine = make()
        machine.regs[6] = 0x2000
        machine.regs[7] = 0x3000
        machine.regs[1] = 4
        for index, value in enumerate([1, 2, 3, 4]):
            machine.memory.write(0x2000 + index, 1, value)
            machine.memory.write(0x3000 + index, 1, value if index < 2 else 9)
        row = target.decode(window([0xF3, 0xA6]), 0x1000)
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertEqual(machine.regs[1], 1)
        self.assertEqual(machine.regs[6], 0x2003)
    def test_cmpsq_and_df(self):
        machine = make()
        machine.df = True
        machine.regs[6] = 0x2000
        machine.regs[7] = 0x3000
        machine.memory.write(0x2000, 8, 5)
        machine.memory.write(0x3000, 8, 7)
        row = target.decode(window([0x48, 0xA7]), 0x1000)
        machine.step(row)
        self.assertTrue(machine.cf)
        self.assertEqual(machine.regs[6], 0x2000 - 8)

if __name__ == "__main__":
    unittest.main()
