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

class StosTests(unittest.TestCase):
    def test_store_byte(self):
        machine = make()
        machine.regs[0] = 0x41
        machine.regs[7] = 0x3000
        row = target.decode(window([0xAA]), 0x1000)
        self.assertEqual(row.op, "stos")
        machine.step(row)
        self.assertEqual(machine.memory.read(0x3000, 1), 0x41)
        self.assertEqual(machine.regs[7], 0x3001)
    def test_stosq(self):
        machine = make()
        machine.regs[0] = 0x0123456789ABCDEF
        machine.regs[7] = 0x3000
        row = target.decode(window([0x48, 0xAB]), 0x1000)
        machine.step(row)
        self.assertEqual(machine.memory.read(0x3000, 8), 0x0123456789ABCDEF)
        self.assertEqual(machine.regs[7], 0x3008)
    def test_rep_stosb_fills(self):
        machine = make()
        machine.regs[0] = 0x5A
        machine.regs[7] = 0x3000
        machine.regs[1] = 4
        row = target.decode(window([0xF3, 0xAA]), 0x1000)
        machine.step(row)
        self.assertEqual([machine.memory.read(0x3000 + i, 1) for i in range(4)],
                         [0x5A] * 4)
        self.assertEqual(machine.regs[1], 0)
        self.assertEqual(machine.regs[7], 0x3004)

if __name__ == "__main__":
    unittest.main()
