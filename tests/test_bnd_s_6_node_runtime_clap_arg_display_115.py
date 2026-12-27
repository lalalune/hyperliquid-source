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

class BndTests(unittest.TestCase):
    def stub(self):
        machine = make()
        machine.memory = Mem()
        machine.regs[0] = 0x2000
        machine.regs[1] = 0xFF
        row = target.decode(window([0xF3, 0x0F, 0x1B, 0x0C, 0x08]), 0x1000)
        self.assertEqual(row.op, "bndmk")
        machine.step(row)
        return machine
    def test_bndmk_bounds(self):
        machine = self.stub()
        self.assertEqual(machine.bnd[1][0], 0x2000)
        self.assertEqual(machine.bnd[1][1], (~0x20FF) & ((1 << 64) - 1))
    def test_checks_record_violation_without_crashing(self):
        machine = self.stub()
        machine.regs[2] = 0x1FFF
        machine.step(target.decode(window([0xF3, 0x0F, 0x1A, 0xCA]), 0x1000))
        self.assertTrue(machine.bnd_violation)
        machine.bnd_violation = False
        machine.regs[2] = 0x2100
        machine.step(target.decode(window([0xF2, 0x0F, 0x1A, 0xCA]), 0x1000))
        self.assertTrue(machine.bnd_violation)
        machine.bnd_violation = False
        machine.step(target.decode(window([0xF2, 0x0F, 0x1B, 0xCA]), 0x1000))
        self.assertFalse(machine.bnd_violation)
        machine.regs[2] = 0x2101
        machine.step(target.decode(window([0xF2, 0x0F, 0x1B, 0xCA]), 0x1000))
        self.assertTrue(machine.bnd_violation)
    def test_bndmov_and_ldx_stx(self):
        machine = self.stub()
        machine.step(target.decode(window([0x66, 0x0F, 0x1A, 0xD1]), 0x1000))
        self.assertEqual(machine.bnd[2], machine.bnd[1])
        machine.regs[0] = 0x3000
        machine.step(target.decode(window([0x66, 0x0F, 0x1B, 0x08]), 0x1000))
        self.assertEqual(machine.memory.store[0x3000], 0x2000)
        machine.memory = Mem({0x3000: 0x1000, 0x3008: 0x1234})
        machine.step(target.decode(window([0x0F, 0x1A, 0x10]), 0x1000))
        self.assertEqual(machine.bnd[2], [0x1000, 0x1234])
        machine.regs[0] = 0x4000
        machine.step(target.decode(window([0x0F, 0x1B, 0x10]), 0x1000))
        self.assertEqual(machine.memory.store[0x4000], 0x1000)
        self.assertEqual(machine.memory.store[0x4008], 0x1234)

if __name__ == "__main__":
    unittest.main()
