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

class KunpckTests(unittest.TestCase):
    def test_kunpck_forms(self):
        machine = make()
        machine.kmask = [0] * 8
        machine.kmask[2] = 0xAB
        machine.kmask[3] = 0xCD
        row = target.decode(window([0xC5, 0xED, 0x4B, 0xCB]), 0x1000)
        self.assertEqual(row.op, "kunpckbw")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0xCDAB)
        machine.kmask[2] = 0x1234
        machine.kmask[3] = 0x5678
        row = target.decode(window([0xC5, 0xEC, 0x4B, 0xCB]), 0x1000)
        self.assertEqual(row.op, "kunpckwd")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0x56781234)
        machine.kmask[2] = 0x89ABCDEF
        machine.kmask[3] = 0x01234567
        row = target.decode(window([0xC4, 0xE1, 0xEC, 0x4B, 0xCB]), 0x1000)
        self.assertEqual(row.op, "kunpckdq")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0x0123456789ABCDEF)
    def test_ktest_flags(self):
        machine = make()
        machine.kmask = [0] * 8
        machine.kmask[1] = 0xF0F0
        machine.kmask[2] = 0x0F0F
        row = target.decode(window([0xC5, 0xF8, 0x99, 0xCA]), 0x1000)
        self.assertEqual(row.op, "ktestw")
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
        machine.kmask[1] = 0
        machine.kmask[2] = 0
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.cf)
        machine.kmask[1] = 0xFF
        machine.kmask[2] = 0x0F
        row = target.decode(window([0xC5, 0xF9, 0x99, 0xCA]), 0x1000)
        self.assertEqual(row.op, "ktestb")
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.cf)

if __name__ == "__main__":
    unittest.main()
