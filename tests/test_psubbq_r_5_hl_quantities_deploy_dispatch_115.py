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

class PsubbqTests(unittest.TestCase):
    def test_psubb_wraps_per_lane(self):
        machine = make()
        machine.xmm[1] = pack([0, 9] + [0] * 14, 1)
        machine.xmm[2] = pack([1, 4] + [0] * 14, 1)
        row = target.decode(window([0x66, 0x0F, 0xF8, 0xCA]), 0x1000)
        self.assertEqual(row.op, "psubb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:2], [0xFF, 5])
    def test_psubq(self):
        machine = make()
        machine.xmm[1] = pack([0, 5], 8)
        machine.xmm[2] = pack([1, 6], 8)
        machine.step(target.decode(window([0x66, 0x0F, 0xFB, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8), [0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF])

if __name__ == "__main__":
    unittest.main()
