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

class MaskMoveTests(unittest.TestCase):
    def test_vpmovb2m_and_m2b_round_trip(self):
        machine = make()
        machine.xmm[2] = pack([0x80, 0x7F, 0xFF, 0x00] + [0] * 12, 1)
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vpmovb2m")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0b0101)
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x28, 0xC9]), 0x1000)
        self.assertEqual(row.op, "vpmovm2b")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:4], [0xFF, 0x00, 0xFF, 0x00])
    def test_vpmovd2m_q2m_and_m2w(self):
        machine = make()
        machine.xmm[2] = pack([0x80000000, 1, 0xFFFFFFFF, 0], 4)
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vpmovd2m")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0b0101)
        machine.xmm[2] = pack([0x8000000000000000, 0x7FFFFFFFFFFFFFFF], 8)
        row = target.decode(window([0x62, 0xF2, 0xFE, 0x08, 0x39, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vpmovq2m")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 0b01)
        machine.kmask[2] = 0b101
        row = target.decode(window([0x62, 0xF2, 0xFE, 0x08, 0x28, 0xCA]), 0x1000)
        self.assertEqual(row.op, "vpmovm2w")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2)[:3], [0xFFFF, 0x0000, 0xFFFF])

if __name__ == "__main__":
    unittest.main()
