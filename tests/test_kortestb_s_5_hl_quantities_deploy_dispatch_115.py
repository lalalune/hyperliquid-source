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

class KortestbTests(unittest.TestCase):
    def test_kortest_flags(self):
        machine = make()
        machine.k[1] = 0b1010
        machine.k[2] = 0b0101
        row = target.decode(window([0xC5, 0xF9, 0x98, 0xCA]), 0x1000)
        self.assertEqual(row.op, "kortestb")
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertTrue(machine.cf)
        machine.k[2] = 0b0010
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.cf)
        machine.k[1] = machine.k[2] = 0
        row = target.decode(window([0xC4, 0xE1, 0xF8, 0x98, 0xCA]), 0x1000)
        self.assertEqual(row.op, "kortestq")
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.cf)

if __name__ == "__main__":
    unittest.main()
