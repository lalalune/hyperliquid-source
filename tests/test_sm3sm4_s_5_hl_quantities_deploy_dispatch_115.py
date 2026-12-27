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

def rotl32(value, count):
    count %= 32
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF if count else value

def sm4_sbox(value):
    rows = [0xE5, 0xF2, 0x79, 0xBC, 0x5E, 0x2F, 0x97, 0xCB]
    def affine(x):
        out = 0
        for i, bits in enumerate(rows):
            rev = int(format(bits, "08b")[::-1], 2)
            out |= (bin(rev & x).count("1") & 1) << i
        return out ^ 0xD3
    def mul(x, y):
        out = 0
        while y:
            if y & 1:
                out ^= x
            x <<= 1
            if x & 0x100:
                x ^= 0x1F5
            y >>= 1
        return out & 0xFF
    inner = affine(value)
    inverse = next((y for y in range(1, 256) if mul(inner, y) == 1), 0) if inner else 0
    return affine(inverse)

class Sm3Sm4Tests(unittest.TestCase):
    def test_sm4_sbox_anchor_and_rnds4(self):
        self.assertEqual(sm4_sbox(0), 0xD6)
        machine = make()
        machine.xmm[2] = pack([0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210], 4)
        machine.xmm[3] = pack([1, 2, 3, 4], 4)
        row = target.decode(window([0xC4, 0xE2, 0x6B, 0xDA, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vsm4rnds4")
        machine.step(row)
        def transform(value):
            sub = sum(sm4_sbox((value >> (8 * i)) & 0xFF) << (8 * i) for i in range(4))
            return (sub ^ rotl32(sub, 2) ^ rotl32(sub, 10)
                    ^ rotl32(sub, 18) ^ rotl32(sub, 24))
        x = [0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210]
        for i in range(4):
            x.append(x[i] ^ transform(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ (i + 1)))
        self.assertEqual(lanes(machine.xmm[1], 4), x[4:])
    def test_sm4key4_and_sm3msg(self):
        machine = make()
        machine.xmm[2] = 0
        machine.xmm[3] = pack([0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269], 4)
        row = target.decode(window([0xC4, 0xE2, 0x6A, 0xDA, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vsm4key4")
        machine.step(row)
        self.assertTrue(any(lanes(machine.xmm[1], 4)))
        machine.xmm[2] = pack([1, 2, 3, 4], 4)
        machine.xmm[3] = pack([5, 6, 7, 8], 4)
        row = target.decode(window([0xC4, 0xE2, 0x68, 0xDA, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vsm3msg1")
        machine.step(row)
        p1 = lambda v: v ^ rotl32(v, 15) ^ rotl32(v, 23)
        state, src = [1, 2, 3, 4], [5, 6, 7, 8]
        expected = [state[i] ^ p1(src[i] ^ rotl32(state[(i + 1) % 4], 15))
                    for i in range(4)]
        self.assertEqual(lanes(machine.xmm[1], 4), expected)
        machine.xmm[2] = pack(state, 4)
        row = target.decode(window([0xC4, 0xE2, 0x69, 0xDA, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vsm3msg2")
        machine.step(row)
        p0 = lambda v: v ^ rotl32(v, 9) ^ rotl32(v, 17)
        expected = [p0(state[i] ^ rotl32(src[i], 7) ^ src[(i + 2) % 4])
                    for i in range(4)]
        self.assertEqual(lanes(machine.xmm[1], 4), expected)
    def test_sm3rnds2_zero_state(self):
        machine = make()
        row = target.decode(window([0xC4, 0xE3, 0x69, 0xDE, 0xCB, 0x05]), 0x1000)
        self.assertEqual(row.op, "vsm3rnds2")
        machine.step(row)
        self.assertTrue(any(lanes(machine.xmm[1], 4)))

if __name__ == "__main__":
    unittest.main()
