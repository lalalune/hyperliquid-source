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

class VcvtUdqTests(unittest.TestCase):
    def test_vcvtpd2udq_ties_to_even_and_indefinite(self):
        machine = make()
        machine.xmm[2] = pack([f64(1.5), f64(2.5)], 8)
        row = target.decode(window([0x62, 0xF1, 0xFC, 0x08, 0x79, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vcvtpd2udq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[:2], [2, 2])
        machine.xmm[2] = pack([f64(-1.0), f64(float("nan"))], 8)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[:2],
                         [0x80000000, 0x80000000])
    def test_truncating_and_ps_forms(self):
        machine = make()
        machine.xmm[2] = pack([f64(3.99), f64(4294967295.0)], 8)
        row = target.decode(window([0x62, 0xF1, 0xFC, 0x08, 0x78, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vcvttpd2udq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[:2], [3, 0xFFFFFFFF])
        machine.xmm[2] = pack([f32(0.5), f32(1.5), f32(2.5), f32(3.5)], 4)
        row = target.decode(window([0x62, 0xF1, 0x7C, 0x08, 0x79, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vcvtps2udq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [0, 2, 2, 4])
        row = target.decode(window([0x62, 0xF1, 0x7C, 0x08, 0x78, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vcvttps2udq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [0, 1, 2, 3])
    def test_vcvtudq2pd_and_ps(self):
        machine = make()
        machine.xmm[2] = pack([3, 0xFFFFFFFF, 0, 0], 4)
        row = target.decode(window([0x62, 0xF1, 0x7E, 0x08, 0x7A, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vcvtudq2pd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8),
                         [f64(3.0), f64(4294967295.0)])
        machine.xmm[2] = pack([1, 2, 3, 16777217], 4)
        row = target.decode(window([0x62, 0xF1, 0x7F, 0x08, 0x7A, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vcvtudq2ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(1.0), f32(2.0), f32(3.0), f32(16777216.0)])

if __name__ == "__main__":
    unittest.main()
