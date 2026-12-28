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

class VcmpTests(unittest.TestCase):
    def test_vcmpps_less_than_mask(self):
        machine = make()
        machine.xmm[2] = pack([f32(1), f32(5), f32(3), f32(4)], 4)
        machine.xmm[3] = pack([f32(2), f32(5), f32(2), f32(9)], 4)
        row = target.decode(window([0xC5, 0xE8, 0xC2, 0xCB, 0x01]), 0x1000)
        self.assertEqual(row.op, "vcmpps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xFFFFFFFF, 0, 0, 0xFFFFFFFF])
    def test_vcmppd_and_scalar_merge(self):
        machine = make()
        machine.xmm[2] = pack([f64(1), f64(5)], 8)
        machine.xmm[3] = pack([f64(2), f64(5)], 8)
        row = target.decode(window([0xC5, 0xE9, 0xC2, 0xCB, 0x02]), 0x1000)
        self.assertEqual(row.op, "vcmppd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8),
                         [0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF])
        machine.xmm[2] = pack([f32(1), 77, 88, 99], 4)
        machine.xmm[3] = pack([f32(1), 0, 0, 0], 4)
        row = target.decode(window([0xC5, 0xEA, 0xC2, 0xCB, 0x00]), 0x1000)
        self.assertEqual(row.op, "vcmpss")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xFFFFFFFF, 77, 88, 99])

if __name__ == "__main__":
    unittest.main()
