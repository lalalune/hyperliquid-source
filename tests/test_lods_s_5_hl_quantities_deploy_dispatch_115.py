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

class LodsTests(unittest.TestCase):
    def test_load_byte(self):
        machine = make()
        machine.regs[0] = 0xFF00
        machine.regs[6] = 0x2000
        machine.memory.write(0x2000, 1, 0x41)
        row = target.decode(window([0xAC]), 0x1000)
        self.assertEqual(row.op, "lods")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0xFF41)
        self.assertEqual(machine.regs[6], 0x2001)
    def test_lodsq(self):
        machine = make()
        machine.regs[6] = 0x2000
        machine.memory.write(0x2000, 8, 0x0123456789ABCDEF)
        row = target.decode(window([0x48, 0xAD]), 0x1000)
        machine.step(row)
        self.assertEqual(machine.regs[0], 0x0123456789ABCDEF)
        self.assertEqual(machine.regs[6], 0x2008)
    def test_rep_lodsb(self):
        machine = make()
        machine.regs[6] = 0x2000
        machine.regs[1] = 3
        for index, value in enumerate([7, 8, 9]):
            machine.memory.write(0x2000 + index, 1, value)
        row = target.decode(window([0xF3, 0xAC]), 0x1000)
        machine.step(row)
        self.assertEqual(machine.regs[0] & 0xFF, 9)
        self.assertEqual(machine.regs[1], 0)
        self.assertEqual(machine.regs[6], 0x2003)

if __name__ == "__main__":
    unittest.main()
