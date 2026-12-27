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

class VaesTests(unittest.TestCase):
    def test_vaesenc_fips_round(self):
        machine = make()
        plain = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        machine.xmm[2] = int.from_bytes(plain, "little")
        machine.xmm[3] = int.from_bytes(key, "little")
        row = target.decode(window([0xC4, 0xE2, 0x69, 0xDC, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vaesenc")
        machine.step(row)
        self.assertEqual(machine.xmm[1].to_bytes(16, "little").hex(),
                         "3925841d02dc09fbdc118597196a0b32")
    def test_enclast_declast_round_trip(self):
        machine = make()
        value = int.from_bytes(bytes(range(16)), "little")
        machine.xmm[2] = value
        machine.xmm[3] = 0
        row = target.decode(window([0xC4, 0xE2, 0x69, 0xDD, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vaesenclast")
        machine.step(row)
        machine.xmm[2] = machine.xmm[1]
        row = target.decode(window([0xC4, 0xE2, 0x69, 0xDF, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vaesdeclast")
        machine.step(row)
        self.assertEqual(machine.xmm[1], value)
        row = target.decode(window([0xC4, 0xE2, 0x69, 0xDE, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vaesdec")
    def test_vpclmulqdq_half_select(self):
        machine = make()
        machine.xmm[2] = 0xB | (3 << 64)
        machine.xmm[3] = 5 | (7 << 64)
        row = target.decode(window([0xC4, 0xE3, 0x69, 0x44, 0xCB, 0x11]), 0x1000)
        self.assertEqual(row.op, "vpclmulqdq")
        machine.step(row)
        self.assertEqual(machine.xmm[1], 9)
        row = target.decode(window([0xC4, 0xE3, 0x69, 0x44, 0xCB, 0x00]), 0x1000)
        machine.step(row)
        self.assertEqual(machine.xmm[1], 29)

if __name__ == "__main__":
    unittest.main()
