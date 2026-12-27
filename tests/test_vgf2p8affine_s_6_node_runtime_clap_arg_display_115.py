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

class Vgf2p8affineTests(unittest.TestCase):
    def test_affine_and_inverse(self):
        machine = make()
        machine.xmm[2] = int.from_bytes(
            bytes([1, 2, 4, 8, 16, 32, 64, 128]) + bytes(8), "little")
        machine.xmm[3] = int.from_bytes(
            bytes([0x53, 0x01, 0x00, 0xFF]) + bytes(12), "little")
        row = target.decode(window([0xC4, 0xE3, 0xE9, 0xCE, 0xCB, 0x63]), 0x1000)
        self.assertEqual(row.op, "vgf2p8affineqb")
        machine.step(row)
        self.assertEqual(machine.xmm[1].to_bytes(16, "little"),
                         bytes([0xB3, 0xF3, 0x73, 0x73, 0x73, 0x73, 0x73, 0x73])
                         + bytes([0x63] * 8))
        row = target.decode(window([0xC4, 0xE3, 0xE9, 0xCF, 0xCB, 0x63]), 0x1000)
        self.assertEqual(row.op, "vgf2p8affineinvqb")
        machine.step(row)
        self.assertEqual(machine.xmm[1].to_bytes(16, "little")[:4],
                         bytes([0xB3, 0xA3, 0xB3, 0xE3]))

if __name__ == "__main__":
    unittest.main()
