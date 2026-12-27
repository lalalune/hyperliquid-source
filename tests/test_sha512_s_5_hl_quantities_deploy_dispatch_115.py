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

def rotr64(value, count):
    return ((value >> count) | (value << (64 - count))) & ((1 << 64) - 1)

class Sha512Tests(unittest.TestCase):
    def stub(self):
        machine = make()
        machine.ymm = [0] * 16
        return machine
    def test_msg1_adds_sigma0_of_next_qword(self):
        machine = self.stub()
        machine.ymm[1] = pack([1, 2, 3, 4], 8)
        machine.xmm[2] = pack([5, 6], 8)
        row = target.decode(window([0xC4, 0xE2, 0x7F, 0xCC, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vsha512msg1")
        machine.step(row)
        sigma0 = lambda v: rotr64(v, 1) ^ rotr64(v, 8) ^ (v >> 7)
        expected = [(d + sigma0(n)) & ((1 << 64) - 1)
                    for d, n in zip([1, 2, 3, 4], [2, 3, 4, 5])]
        self.assertEqual(lanes(machine.ymm[1], 8)[:2], expected[:2])
        self.assertEqual((machine.ymm[1] >> 128) & ((1 << 64) - 1), expected[2])
        self.assertEqual(machine.ymm[1] >> 192, expected[3])
    def test_msg2_adds_sigma1(self):
        machine = self.stub()
        machine.ymm[1] = pack([10, 20, 30, 40], 8)
        machine.ymm[2] = pack([1, 2, 3, 4], 8)
        row = target.decode(window([0xC4, 0xE2, 0x7F, 0xCD, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vsha512msg2")
        machine.step(row)
        sigma1 = lambda v: rotr64(v, 19) ^ rotr64(v, 61) ^ (v >> 6)
        mask = (1 << 64) - 1
        r0 = (10 + sigma1(3)) & mask
        r1 = (20 + sigma1(4)) & mask
        expected = [r0, r1, (30 + sigma1(r0)) & mask, (40 + sigma1(r1)) & mask]
        got = [(machine.ymm[1] >> (64 * i)) & mask for i in range(4)]
        self.assertEqual(got, expected)
    def test_rnds2_two_rounds(self):
        machine = self.stub()
        machine.ymm[1] = pack([1, 2, 3, 4], 8)
        machine.ymm[2] = pack([5, 6, 7, 8], 8)
        machine.xmm[0] = pack([9, 10], 8)
        row = target.decode(window([0xC4, 0xE2, 0x6F, 0xCB, 0xC8]), 0x1000)
        self.assertEqual(row.op, "vsha512rnds2")
        machine.step(row)
        mask = (1 << 64) - 1
        a, b, e, f, c, d, g, h = 1, 2, 3, 4, 5, 6, 7, 8
        for key in (9, 10):
            t1 = (h + (rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41))
                  + ((e & f) ^ (~e & g)) + key) & mask
            t2 = ((rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39))
                  + ((a & b) ^ (a & c) ^ (b & c))) & mask
            h, g, f, e, d, c, b, a = g, f, e, (d + t1) & mask, c, b, a, (t1 + t2) & mask
        got = [(machine.ymm[1] >> (64 * i)) & mask for i in range(4)]
        self.assertEqual(got, [a, b, e, f])

if __name__ == "__main__":
    unittest.main()
