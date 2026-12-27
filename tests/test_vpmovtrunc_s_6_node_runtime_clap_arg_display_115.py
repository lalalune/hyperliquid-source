import math, pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target  # noqa: E402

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

class VpmovTruncTests(unittest.TestCase):
    def test_vpmovqd_and_qw_qb(self):
        machine = make()
        machine.xmm[2] = pack([0x1122334455667788, 0x99AABBCCDDEEFF00], 8)
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x35, 0xD1]), 0x1000)
        self.assertEqual(row.op, "vpmovqd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [0x55667788, 0xDDEEFF00, 0, 0])
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x34, 0xD1]), 0x1000)
        self.assertEqual(row.op, "vpmovqw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2)[:2], [0x7788, 0xFF00])
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x32, 0xD1]), 0x1000)
        self.assertEqual(row.op, "vpmovqb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:2], [0x88, 0x00])
    def test_vpmovdw_db_wb(self):
        machine = make()
        machine.xmm[2] = pack([0xAABBCCDD, 0x11223344, 5, 0xFFFFFFFF], 4)
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x33, 0xD1]), 0x1000)
        self.assertEqual(row.op, "vpmovdw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2)[:4],
                         [0xCCDD, 0x3344, 5, 0xFFFF])
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x31, 0xD1]), 0x1000)
        self.assertEqual(row.op, "vpmovdb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:4], [0xDD, 0x44, 5, 0xFF])
        machine.xmm[2] = pack([0x1234, 0xABCD] + [0xFF00] * 6, 2)
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x30, 0xD1]), 0x1000)
        self.assertEqual(row.op, "vpmovwb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:3], [0x34, 0xCD, 0x00])

if __name__ == "__main__":
    unittest.main()
