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

class FxsaveTests(unittest.TestCase):
    def test_mxcsr_and_fx_area(self):
        machine = make()
        machine.regs[3] = 0x2000
        machine.memory.write(0x2000, 4, 0x7F80)
        row = target.decode(window([0x0F, 0xAE, 0x13]), 0x1000)
        self.assertEqual(row.op, "ldmxcsr")
        machine.step(row)
        self.assertEqual(machine.mxcsr, 0x7F80)
        machine.regs[3] = 0x2010
        row = target.decode(window([0x0F, 0xAE, 0x1B]), 0x1000)
        self.assertEqual(row.op, "stmxcsr")
        machine.step(row)
        self.assertEqual(machine.memory.read(0x2010, 4), 0x7F80)
        row = target.decode(window([0x0F, 0xAE, 0x03]), 0x1000)
        self.assertEqual(row.op, "fxsave")
        machine.step(row)
        row = target.decode(window([0x0F, 0xAE, 0x0B]), 0x1000)
        self.assertEqual(row.op, "fxrstor")
        machine.step(row)
        self.assertEqual(machine.fx_ops,
                         [("fxsave", 0x2010), ("fxrstor", 0x2010)])

if __name__ == "__main__":
    unittest.main()
