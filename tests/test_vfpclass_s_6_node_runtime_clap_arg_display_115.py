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

class VfpclassTests(unittest.TestCase):
    def test_vfpclassps_classes(self):
        machine = make()
        machine.xmm[2] = pack([0x7FC00000, 0x00000000, 0x80000000,
                               0x7F800000], 4)
        row = target.decode(window([0x62, 0xF3, 0x7D, 0x08, 0x66, 0xCA, 0x0F]),
                            0x1000)
        self.assertEqual(row.op, "vfpclassps")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0b1111)
        machine.xmm[2] = pack([0xFF800000, 0x00000001, f32(-1.5),
                               0x7F800001], 4)
        row = target.decode(window([0x62, 0xF3, 0x7D, 0x08, 0x66, 0xCA, 0xF0]),
                            0x1000)
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0b1111)
        machine.xmm[2] = pack([f32(1.0), 0xFF800000, 0x7FC00000, 0], 4)
        row = target.decode(window([0x62, 0xF3, 0x7D, 0x08, 0x66, 0xCA, 0x19]),
                            0x1000)
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0b0110)
    def test_vfpclasspd_and_scalar(self):
        machine = make()
        machine.xmm[2] = pack([f64(-2.0), 0x7FF0000000000000], 8)
        row = target.decode(window([0x62, 0xF3, 0xFD, 0x08, 0x66, 0xCA, 0x48]),
                            0x1000)
        self.assertEqual(row.op, "vfpclasspd")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0b11)
        machine.xmm[2] = pack([0x80000000, 0x7F800000, 0, 0], 4)
        row = target.decode(window([0x62, 0xF3, 0x7D, 0x08, 0x67, 0xCA, 0x04]),
                            0x1000)
        self.assertEqual(row.op, "vfpclassss")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0b1)
        machine.xmm[2] = pack([0xFFF0000000000000, 0], 8)
        row = target.decode(window([0x62, 0xF3, 0xFD, 0x08, 0x67, 0xCA, 0x10]),
                            0x1000)
        self.assertEqual(row.op, "vfpclasssd")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0b1)

if __name__ == "__main__":
    unittest.main()
