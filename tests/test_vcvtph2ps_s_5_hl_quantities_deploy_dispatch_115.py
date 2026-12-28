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
    machine.ymm = [0] * 16
    machine.mxcsr = 0x1F80
    machine.k = [0] * 8
    machine.pkru = 0
    machine.memory = Mem()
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

class Vcvtph2psTests(unittest.TestCase):
    def test_half_conversion(self):
        machine = make()
        machine.xmm[1] = pack([0x3C00, 0xC000, 0x3800, 0], 2)
        row = target.decode(window([0xC4, 0xE2, 0x79, 0x13, 0xC1]), 0x1000)
        self.assertEqual(row.op, "vcvtph2ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 4),
                         [f32(x) for x in (1, -2, 0.5, 0)])
        machine.xmm[1] = pack([f32(x) for x in (1, -2, 0.5, 65504)], 4)
        row = target.decode(
            window([0xC4, 0xE3, 0x79, 0x1D, 0xC8, 0x00]), 0x1000)
        self.assertEqual(row.op, "vcvtps2ph")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2)[:4],
                         [0x3C00, 0xC000, 0x3800, 0x7BFF])
        self.assertEqual(machine.xmm[0] >> 64, 0)

if __name__ == "__main__":
    unittest.main()
