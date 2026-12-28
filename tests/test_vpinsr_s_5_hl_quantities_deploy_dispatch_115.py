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

class VpinsrTests(unittest.TestCase):
    def test_vpinsrb_and_vpextrb(self):
        machine = make()
        machine.xmm[2] = pack([10, 20, 30, 40], 1) | pack([0], 1)
        machine.xmm[2] = sum(v << (8 * i) for i, v in
                             enumerate([10, 20, 30, 40] + [0] * 12))
        machine.regs[0] = 0xAB
        row = target.decode(window([0xC4, 0xE3, 0x69, 0x20, 0xC8, 0x03]),
                            0x1000)
        self.assertEqual(row.op, "vpinsrb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:4], [10, 20, 30, 0xAB])
        machine.regs[0] = 0
        row = target.decode(window([0xC4, 0xE3, 0x79, 0x14, 0xC8, 0x03]),
                            0x1000)
        self.assertEqual(row.op, "vpextrb")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0xAB)
    def test_vpinsrw_word_lane(self):
        machine = make()
        machine.xmm[2] = pack([10, 20, 30, 40, 50, 60, 70, 80], 2)
        machine.regs[0] = 0xBEEF
        row = target.decode(window([0xC5, 0xE9, 0xC4, 0xC8, 0x05]), 0x1000)
        self.assertEqual(row.op, "vpinsrw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [10, 20, 30, 40, 50, 0xBEEF, 70, 80])

if __name__ == "__main__":
    unittest.main()
