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

class VblendTests(unittest.TestCase):
    def test_vblendps_imm_selects_lanes(self):
        machine = make()
        machine.xmm[2] = pack([10, 20, 30, 40], 4)
        machine.xmm[3] = pack([1, 2, 3, 4], 4)
        row = target.decode(window([0xC4, 0xE3, 0x69, 0x0C, 0xCB, 0x05]),
                            0x1000)
        self.assertEqual(row.op, "vblendps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [1, 20, 3, 40])
    def test_vpblendw_and_vblendpd_decode(self):
        machine = make()
        machine.xmm[2] = pack([10, 20, 30, 40, 50, 60, 70, 80], 2)
        machine.xmm[3] = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        row = target.decode(window([0xC4, 0xE3, 0x69, 0x0E, 0xCB, 0x33]),
                            0x1000)
        self.assertEqual(row.op, "vpblendw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [1, 2, 30, 40, 5, 6, 70, 80])
        row = target.decode(window([0xC4, 0xE3, 0x69, 0x0D, 0xCB, 0x01]),
                            0x1000)
        self.assertEqual(row.op, "vblendpd")

if __name__ == "__main__":
    unittest.main()
