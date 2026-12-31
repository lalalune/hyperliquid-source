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

class X87Tests(unittest.TestCase):
    def stub(self):
        machine = make()
        machine.memory = Mem({0x2000: f32(1.5)})
        machine.regs[0] = 0x2000
        machine.regs[3] = 0x3000
        return machine
    def test_fld_fadd_fstp_m32(self):
        machine = self.stub()
        row = target.decode(window([0xD9, 0x00]), 0x1000)
        self.assertEqual(row.op, "fld")
        machine.step(row)
        machine.memory.store[0x2000] = f32(2.25)
        machine.step(target.decode(window([0xD8, 0x00]), 0x1000))
        self.assertEqual(machine.fpu, [3.75])
        machine.step(target.decode(window([0xD9, 0x1B]), 0x1000))
        self.assertEqual(machine.memory.store[0x3000], f32(3.75))
        self.assertEqual(machine.fpu, [])
    def test_fild_fistp_and_fcom(self):
        machine = self.stub()
        machine.memory.store[0x2000] = (-7) & 0xFFFFFFFF
        machine.step(target.decode(window([0xDB, 0x00]), 0x1000))
        self.assertEqual(machine.fpu, [-7.0])
        machine.step(target.decode(window([0xDF, 0x3B]), 0x1000))
        self.assertEqual(machine.memory.store[0x3000], (-7) & 0xFFFFFFFFFFFFFFFF)
        machine.step(target.decode(window([0xD9, 0xE8]), 0x1000))
        machine.memory.store[0x2000] = f32(2.0)
        machine.step(target.decode(window([0xD8, 0x10]), 0x1000))
        self.assertEqual(machine.fpu_status, 0x0100)
    def test_fsqrt_fchs_fabs_fxch(self):
        machine = self.stub()
        machine.memory.store[0x2000] = f32(9.0)
        machine.step(target.decode(window([0xD9, 0x00]), 0x1000))
        machine.step(target.decode(window([0xD9, 0xFA]), 0x1000))
        self.assertEqual(machine.fpu, [3.0])
        machine.step(target.decode(window([0xD9, 0xE0]), 0x1000))
        self.assertEqual(machine.fpu, [-3.0])
        machine.step(target.decode(window([0xD9, 0xE1]), 0x1000))
        machine.step(target.decode(window([0xD9, 0xEE]), 0x1000))
        machine.step(target.decode(window([0xD9, 0xC9]), 0x1000))
        self.assertEqual(machine.fpu, [0.0, 3.0])

if __name__ == "__main__":
    unittest.main()
