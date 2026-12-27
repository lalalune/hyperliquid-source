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

class VtestTests(unittest.TestCase):
    def test_vtestps_flags(self):
        machine = make()
        sign = 0x80000000
        machine.xmm[1] = pack([sign, 0, sign, 0], 4)
        machine.xmm[2] = pack([sign, sign, 0, 0], 4)
        row = target.decode(window([0xC4, 0xE2, 0x79, 0x0E, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vtestps")
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.cf)
        machine.xmm[2] = pack([sign, 0, 0, 0], 4)
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertTrue(machine.cf)
        machine.xmm[1] = 0
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
    def test_vptest_byte_signs(self):
        machine = make()
        machine.xmm[1] = pack([0x80] + [0] * 15, 1)
        machine.xmm[2] = pack([0x80] + [0] * 15, 1)
        row = target.decode(window([0xC4, 0xE2, 0x79, 0x17, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vptest")
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertTrue(machine.cf)

if __name__ == "__main__":
    unittest.main()
