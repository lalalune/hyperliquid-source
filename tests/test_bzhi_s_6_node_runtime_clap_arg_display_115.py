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

class BzhiTests(unittest.TestCase):
    def test_bmi2_family(self):
        machine = make()
        machine.regs[3] = 0xFF
        machine.regs[1] = 3
        row = target.decode(window([0xC4, 0xE2, 0x70, 0xF5, 0xC3]), 0x1000)
        self.assertEqual(row.op, "bzhi")
        machine.step(row)
        self.assertEqual(machine.regs[0], 7)
        self.assertFalse(machine.cf)
        # pdep eax, ebx, ecx: deposit ebx bits under ecx mask (rm=ecx)
        machine.regs[3] = 0b11
        machine.regs[1] = 0b1010
        row = target.decode(window([0xC4, 0xE2, 0x63, 0xF5, 0xC1]), 0x1000)
        self.assertEqual(row.op, "pdep")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0b1010)
        machine.regs[2] = 0x80000000
        machine.regs[1] = 2
        row = target.decode(window([0xC4, 0xE2, 0x63, 0xF6, 0xC1]), 0x1000)
        self.assertEqual(row.op, "mulx")
        machine.step(row)
        self.assertEqual(machine.regs[3], 0)
        self.assertEqual(machine.regs[0], 1)
        machine.regs[3] = 0xFFFFFFF0
        machine.regs[1] = 2
        row = target.decode(window([0xC4, 0xE2, 0x72, 0xF7, 0xC3]), 0x1000)
        self.assertEqual(row.op, "sarx")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0xFFFFFFFC)
        machine.regs[3] = 0x80000001
        row = target.decode(
            window([0xC4, 0xE3, 0x7B, 0xF0, 0xC3, 0x01]), 0x1000)
        self.assertEqual(row.op, "rorx")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0xC0000000)

if __name__ == "__main__":
    unittest.main()
