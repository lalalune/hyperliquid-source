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
            for shift in range(0, 8 * 32, 8 * size)]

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

class VexAvxTests(unittest.TestCase):
    def test_vbroadcastss_ymm_and_vbroadcastsd(self):
        machine = make()
        machine.xmm[2] = f32(2.5)
        row = target.decode(window([0xC4, 0xE2, 0x7D, 0x18, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vbroadcastss")
        machine.step(row)
        self.assertEqual(lanes(machine.ymm[1], 4), [f32(2.5)] * 8)
        machine.xmm[2] = f64(1.25)
        machine.step(target.decode(window([0xC4, 0xE2, 0xFD, 0x19, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.ymm[1], 8), [f64(1.25)] * 4)
    def test_vpermilps_and_vpermilpd(self):
        machine = make()
        machine.xmm[2] = pack([10, 20, 30, 40], 4)
        machine.xmm[3] = pack([3, 2, 1, 0], 4)
        machine.step(target.decode(window([0xC4, 0xE2, 0x69, 0x0C, 0xCB]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4)[:4], [40, 30, 20, 10])
        machine.xmm[2] = pack([111, 222], 8)
        machine.xmm[3] = pack([2, 0], 8)
        machine.step(target.decode(window([0xC4, 0xE2, 0xE9, 0x0D, 0xCB]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8)[:2], [222, 111])
    def test_insert_extract_perm2f128(self):
        machine = make()
        machine.ymm = [0] * 16
        machine.ymm[2] = pack([1, 2, 3, 4], 4) | pack([5, 6, 7, 8], 4) << 128
        machine.xmm[3] = pack([9, 9, 9, 9], 4)
        machine.step(target.decode(
            window([0xC4, 0xE3, 0x6D, 0x18, 0xCB, 0x01]), 0x1000))
        self.assertEqual(lanes(machine.ymm[1], 4),
                         [1, 2, 3, 4, 9, 9, 9, 9])
        machine.step(target.decode(
            window([0xC4, 0xE3, 0x7D, 0x19, 0xCA, 0x01]), 0x1000))
        self.assertEqual(lanes(machine.xmm[2], 4)[:4], [9, 9, 9, 9])
        machine.ymm[2] = pack([1, 2, 3, 4], 4) | pack([5, 6, 7, 8], 4) << 128
        machine.ymm[3] = pack([21, 22, 23, 24], 4) | pack([25, 26, 27, 28], 4) << 128
        machine.step(target.decode(
            window([0xC4, 0xE3, 0x6D, 0x06, 0xCB, 0x21]), 0x1000))
        self.assertEqual(lanes(machine.ymm[1], 4),
                         [5, 6, 7, 8, 21, 22, 23, 24])

if __name__ == "__main__":
    unittest.main()
