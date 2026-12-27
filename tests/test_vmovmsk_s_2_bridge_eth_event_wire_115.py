import math, pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bridge_eth_event_wire_115 as target  # noqa: E402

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

class VmovmskTests(unittest.TestCase):
    def test_vmovmskps_sign_bits(self):
        machine = make()
        sign = 0x80000000
        machine.xmm[1] = pack([sign, 0, sign, sign], 4)
        machine.regs[0] = 0xFFFFFFFFFFFFFFFF
        row = target.decode(window([0xC5, 0xF8, 0x50, 0xC1]), 0x1000)
        self.assertEqual(row.op, "vmovmskps")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0b1101)
    def test_vpmovmskb_byte_signs(self):
        machine = make()
        machine.xmm[1] = pack([0x80, 0, 0xFF, 0x7F] + [0] * 12, 1)
        row = target.decode(window([0xC5, 0xF9, 0xD7, 0xC1]), 0x1000)
        self.assertEqual(row.op, "vpmovmskb")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0b0101)

if __name__ == "__main__":
    unittest.main()
