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

class Vcvt2siTests(unittest.TestCase):
    def test_round_trunc_and_indefinite(self):
        machine = make()
        machine.xmm[3] = pack([f32(2.5), 0, 0, 0], 4)
        row = target.decode(window([0xC5, 0xFA, 0x2D, 0xC3]), 0x1000)
        self.assertEqual(row.op, "vcvtss2si")
        machine.step(row)
        self.assertEqual(machine.regs[0], 2)
        machine.xmm[3] = pack([f32(-2.9), 0, 0, 0], 4)
        row = target.decode(window([0xC5, 0xFA, 0x2C, 0xC3]), 0x1000)
        self.assertEqual(row.op, "vcvttss2si")
        machine.step(row)
        self.assertEqual(machine.regs[0], (-2) & 0xFFFFFFFF)
        machine.xmm[3] = pack([f64(1234567890123.0), 0], 8)
        row = target.decode(window([0xC4, 0xE1, 0xFB, 0x2D, 0xC3]), 0x1000)
        self.assertEqual(row.op, "vcvtsd2si")
        machine.step(row)
        self.assertEqual(machine.regs[0], 1234567890123)
        machine.xmm[3] = pack([f64(float("nan")), 0], 8)
        row = target.decode(window([0xC4, 0xE1, 0xFB, 0x2C, 0xC3]), 0x1000)
        self.assertEqual(row.op, "vcvttsd2si")
        machine.step(row)
        self.assertEqual(machine.regs[0], 1 << 63)

if __name__ == "__main__":
    unittest.main()
