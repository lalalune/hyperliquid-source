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

class Vshuf128xTests(unittest.TestCase):
    def test_chunk_select(self):
        machine = make()
        machine.ymm[2] = pack([10, 11, 12, 13], 4) | pack([14, 15, 16, 17], 4) << 128
        machine.ymm[3] = pack([20, 21, 22, 23], 4) | pack([24, 25, 26, 27], 4) << 128
        for imm, low, high in [(0, 10, 20), (1, 14, 20), (2, 10, 24), (3, 14, 24)]:
            row = target.decode(
                window([0x62, 0xF3, 0x6D, 0x28, 0x23, 0xCB, imm]), 0x1000)
            self.assertEqual(row.op, "vshuff32x4")
            machine.step(row)
            self.assertEqual(machine.ymm[1] & 0xFFFFFFFF, low)
            self.assertEqual(machine.ymm[1] >> 128 & 0xFFFFFFFF, high)
        row = target.decode(window([0x62, 0xF3, 0xED, 0x28, 0x43, 0xCB, 0x02]), 0x1000)
        self.assertEqual(row.op, "vshufi64x2")
        machine.step(row)
        self.assertEqual(machine.ymm[1] >> 128 & 0xFFFFFFFF, 24)

if __name__ == "__main__":
    unittest.main()
