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

class SetssbsyTests(unittest.TestCase):
    def test_shadow_stack_state(self):
        machine = make()
        machine.regs[0] = 0x2000
        machine.memory.write(0x2000, 8, 0x3001)
        row = target.decode(window([0xF3, 0x0F, 0x01, 0x28]), 0x1000)
        self.assertEqual(row.op, "rstorssp")
        machine.step(row)
        self.assertEqual(machine.ssp, 0x3000)
        self.assertTrue(machine.ssbsy)
        machine.regs[0] = 2
        row = target.decode(window([0xF3, 0x48, 0x0F, 0xAE, 0xE8]), 0x1000)
        self.assertEqual(row.op, "incsspq")
        machine.step(row)
        self.assertEqual(machine.ssp, 0x3010)
        row = target.decode(window([0xF3, 0x48, 0x0F, 0x1E, 0xC9]), 0x1000)
        self.assertEqual(row.op, "rdsspq")
        machine.step(row)
        self.assertEqual(machine.regs[1], 0x3010)
        row = target.decode(window([0xF3, 0x0F, 0x01, 0xEA]), 0x1000)
        self.assertEqual(row.op, "saveprevssp")
        machine.step(row)
        self.assertEqual(machine.prev_ssp, 0x3010)
        self.assertFalse(machine.ssbsy)
        machine.regs[0] = 0x2000
        row = target.decode(window([0xF3, 0x0F, 0xAE, 0x30]), 0x1000)
        self.assertEqual(row.op, "clrssbsy")
        machine.step(row)
        self.assertEqual(machine.memory.read(0x2000, 8), 0x3000)

if __name__ == "__main__":
    unittest.main()
