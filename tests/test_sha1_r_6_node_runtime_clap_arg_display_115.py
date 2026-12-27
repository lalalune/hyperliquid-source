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

class Sha1Tests(unittest.TestCase):
    def test_msg1_and_msg2(self):
        machine = make()
        machine.xmm[1] = pack([1, 2, 4, 8], 4)
        machine.xmm[2] = pack([16, 32, 64, 128], 4)
        row = target.decode(window([0x0F, 0x38, 0xC9, 0xCA]), 0x1000)
        self.assertEqual(row.op, "sha1msg1")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [129, 18, 36, 72])
        machine.xmm[1] = pack([1, 0, 0, 0], 4)
        machine.xmm[2] = pack([0, 0, 0, 0], 4)
        machine.step(target.decode(window([0x0F, 0x38, 0xCA, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [2, 0, 0, 0])
    def test_nexte(self):
        machine = make()
        machine.xmm[1] = pack([0, 0, 0, 0x40000000], 4)
        machine.xmm[2] = pack([0, 0, 0, 0x10], 4)
        machine.step(target.decode(window([0x0F, 0x38, 0xC8, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [0, 0, 0, 0x10000010])
    def test_rnds4_mode0(self):
        machine = make()
        machine.xmm[1] = pack([4, 3, 2, 1], 4)
        machine.xmm[2] = pack([8, 7, 6, 5], 4)
        row = target.decode(window([0x0F, 0x3A, 0xCC, 0xCA, 0x00]), 0x1000)
        self.assertEqual(row.op, "sha1rnds4")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0x16A09E71, 0x2AB46C8C, 0x74B8BFB8, 0xB41B02DF])

if __name__ == "__main__":
    unittest.main()
