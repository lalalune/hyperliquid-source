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

class Vbmi2Tests(unittest.TestCase):
    def test_vpshldvd_funnel_left(self):
        machine = make()
        machine.xmm[1] = pack([0x80000001, 0, 0, 0], 4)
        machine.xmm[2] = pack([0x40000000, 0, 0, 0], 4)
        machine.xmm[3] = pack([1, 0, 0, 0], 4)
        row = target.decode(window([0x62, 0xF2, 0x6D, 0x08, 0x71, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpshldvd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[0], 0x00000002)
    def test_vpshrdvd_and_qword_forms(self):
        machine = make()
        machine.xmm[1] = pack([0x00000001, 0, 0, 0], 4)
        machine.xmm[2] = pack([0x80000000, 0, 0, 0], 4)
        machine.xmm[3] = pack([1, 0, 0, 0], 4)
        row = target.decode(window([0x62, 0xF2, 0x6D, 0x08, 0x73, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpshrdvd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[0], 0xC0000000)
        machine.xmm[1] = pack([0x8000000000000001, 0], 8)
        machine.xmm[2] = pack([0x4000000000000000, 0], 8)
        machine.xmm[3] = pack([1, 63], 8)
        row = target.decode(window([0x62, 0xF2, 0xED, 0x08, 0x71, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpshldvq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8)[0], 2)
        machine.xmm[1] = pack([1, 0], 8)
        machine.xmm[2] = pack([0x8000000000000000, 0], 8)
        machine.xmm[3] = pack([1, 0], 8)
        row = target.decode(window([0x62, 0xF2, 0xED, 0x08, 0x73, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vpshrdvq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8)[0], 0xC000000000000000)

if __name__ == "__main__":
    unittest.main()
