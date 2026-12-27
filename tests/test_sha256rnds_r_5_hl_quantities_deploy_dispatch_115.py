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

class Sha256rndsTests(unittest.TestCase):
    def test_two_rounds(self):
        machine = make()
        machine.xmm[0] = pack([9, 10, 0, 0], 4)
        machine.xmm[1] = pack([8, 7, 6, 5], 4)
        machine.xmm[2] = pack([4, 3, 2, 1], 4)
        row = target.decode(window([0x0F, 0x38, 0xCB, 0xCA]), 0x1000)
        self.assertEqual(row.op, "sha256rnds2")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0x0C60019B, 0x6F50C19D, 0x4C680596, 0x8F0EFCAE])

if __name__ == "__main__":
    unittest.main()
