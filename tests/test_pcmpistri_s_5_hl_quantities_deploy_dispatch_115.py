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

class PcmpistriTests(unittest.TestCase):
    def stub(self, left, right):
        machine = make()
        machine.af = True
        machine.xmm[1] = pack(list(left), 1)
        machine.xmm[2] = pack(list(right), 1)
        return machine
    def test_equal_any_index_and_flags(self):
        machine = self.stub(b"xyz", b"hello x")
        row = target.decode(window([0x66, 0x0F, 0x3A, 0x63, 0xCA, 0x00]), 0x1000)
        self.assertEqual(row.op, "pcmpistri")
        machine.step(row)
        self.assertEqual(machine.regs[1], 6)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.sf)
        self.assertFalse(machine.of)
        self.assertFalse(machine.af)
    def test_ranges_signed_bytes(self):
        machine = self.stub(bytes([0xF6, 0xFF, 0x30, 0x39]), b"a5")
        machine.step(target.decode(window([0x66, 0x0F, 0x3A, 0x63, 0xCA, 0x06]), 0x1000))
        self.assertEqual(machine.regs[1], 1)
    def test_equal_each_mask_and_negative_masked(self):
        machine = self.stub(b"abc", b"axc")
        machine.step(target.decode(window([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x08]), 0x1000))
        self.assertEqual(machine.xmm[0], 0xFFFD)
        self.assertTrue(machine.of)
        machine = self.stub(b"xyz", b"hello x")
        machine.step(target.decode(window([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x30]), 0x1000))
        self.assertEqual(machine.xmm[0], 0x3F)
    def test_equal_ordered_and_explicit_lengths(self):
        machine = self.stub(b"bc", b"abcd bc")
        machine.step(target.decode(window([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x0C]), 0x1000))
        self.assertEqual(machine.xmm[0], 0x22)
        machine = self.stub(b"needle", b"xxneedle")
        machine.regs[0] = 6
        machine.regs[2] = 8
        row = target.decode(window([0x66, 0x0F, 0x3A, 0x61, 0xCA, 0x0C]), 0x1000)
        self.assertEqual(row.op, "pcmpestri")
        machine.step(row)
        self.assertEqual(machine.regs[1], 2)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.sf)
    def test_byte_mask_output(self):
        machine = self.stub(b"bc", b"abcd bc")
        machine.step(target.decode(window([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x4C]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 1)[1], 0xFF)
        self.assertEqual(lanes(machine.xmm[0], 1)[5], 0xFF)
        self.assertEqual(lanes(machine.xmm[0], 1)[0], 0)

if __name__ == "__main__":
    unittest.main()
