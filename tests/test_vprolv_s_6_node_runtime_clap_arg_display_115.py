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

class VprolvTests(unittest.TestCase):
    def test_vprolvd_and_vprorvd(self):
        machine = make()
        machine.xmm[2] = pack([0x80000001, 0x12345678, 0, 0xFFFFFFFF], 4)
        machine.xmm[3] = pack([1, 4, 5, 0], 4)
        row = target.decode(window([0x62, 0xF2, 0x6D, 0x08, 0x15, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vprolvd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [3, 0x23456781, 0, 0xFFFFFFFF])
        machine.xmm[3] = pack([1, 4, 5, 32], 4)
        row = target.decode(window([0x62, 0xF2, 0x6D, 0x08, 0x14, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vprorvd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xC0000000, 0x81234567, 0, 0xFFFFFFFF])
    def test_imm_forms_dest_in_vvvv(self):
        machine = make()
        machine.xmm[2] = pack([0x80000001, 0x12345678, 0, 0xFFFFFFFF], 4)
        row = target.decode(window([0x62, 0xF1, 0x75, 0x08, 0x72, 0xCA, 0x03]),
                            0x1000)
        self.assertEqual(row.op, "vprold")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xC, 0x91A2B3C4, 0, 0xFFFFFFFF])
        row = target.decode(window([0x62, 0xF1, 0x75, 0x08, 0x72, 0xC2, 0x03]),
                            0x1000)
        self.assertEqual(row.op, "vprord")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0x30000000, 0xC2468ACF, 0, 0xFFFFFFFF])
        machine.xmm[2] = pack([0x8000000000000001, 0x0123456789ABCDEF], 8)
        row = target.decode(window([0x62, 0xF2, 0xED, 0x08, 0x15, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vprolvq")
        machine.xmm[3] = pack([1, 4], 8)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8),
                         [3, 0x123456789ABCDEF0])

if __name__ == "__main__":
    unittest.main()
