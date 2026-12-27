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

class VinsertpsTests(unittest.TestCase):
    def test_vinsertps_lane_and_zero_mask(self):
        machine = make()
        machine.xmm[2] = pack([10, 20, 30, 40], 4)
        machine.xmm[3] = pack([99, 98, 97, 96], 4)
        row = target.decode(window([0xC4, 0xE3, 0x69, 0x21, 0xCB, 0x10]),
                            0x1000)
        self.assertEqual(row.op, "vinsertps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [10, 99, 30, 40])
        row = target.decode(window([0xC4, 0xE3, 0x69, 0x21, 0xCB, 0xE5]),
                            0x1000)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [0, 20, 96, 40])
    def test_vextractps(self):
        machine = make()
        machine.xmm[1] = pack([10, 20, 30, 40], 4)
        row = target.decode(window([0xC4, 0xE3, 0x79, 0x17, 0xC8, 0x02]),
                            0x1000)
        self.assertEqual(row.op, "vextractps")
        machine.step(row)
        self.assertEqual(machine.regs[0], 30)

if __name__ == "__main__":
    unittest.main()
