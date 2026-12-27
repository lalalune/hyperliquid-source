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

class EnterTests(unittest.TestCase):
    def stub(self):
        machine = make()
        store = {}
        class Mem:
            def write(self, addr, count, value):
                store[addr] = value & ((1 << (8 * count)) - 1)
            def read(self, addr, count):
                return store.get(addr, 0)
        machine.memory = Mem()
        machine.regs[4] = 0x1000
        machine.regs[5] = 0x2000
        return machine, store
    def test_enter_level0(self):
        machine, store = self.stub()
        row = target.decode(window([0xC8, 0x10, 0x00, 0x00]), 0x1000)
        self.assertEqual(row.op, "enter")
        machine.step(row)
        self.assertEqual(store[0xFF8], 0x2000)
        self.assertEqual(machine.regs[5], 0xFF8)
        self.assertEqual(machine.regs[4], 0xFE8)
    def test_enter_level1(self):
        machine, store = self.stub()
        machine.step(target.decode(window([0xC8, 0x08, 0x00, 0x01]), 0x1000))
        self.assertEqual(store[0xFF8], 0x2000)
        self.assertEqual(store[0xFF0], 0xFF8)
        self.assertEqual(machine.regs[5], 0xFF8)
        self.assertEqual(machine.regs[4], 0xFE8)

if __name__ == "__main__":
    unittest.main()
