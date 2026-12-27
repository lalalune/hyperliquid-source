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

class Vrcp28psTests(unittest.TestCase):
    def test_er_approximations(self):
        machine = make()
        machine.zmm = [0] * 32
        machine.zmm[2] = sum(f32(v) << (32 * i) for i, v in
                              enumerate([1.0, 2.0, 4.0, 0.5] + [1.0] * 12))
        row = target.decode(window([0x62, 0xF2, 0x7D, 0x48, 0xCA, 0xCA]),
                            0x1000)
        self.assertEqual(row.op, "vrcp28ps")
        machine.step(row)
        got = [struct.unpack("<f", ((machine.zmm[1] >> (32 * i))
               & 0xFFFFFFFF).to_bytes(4, "little"))[0] for i in range(4)]
        self.assertEqual(got, [1.0, 0.5, 0.25, 2.0])
        machine.zmm[2] = sum(f32(v) << (32 * i) for i, v in
                              enumerate([0.0, 1.0, 2.0, -1.0] + [0.0] * 12))
        row = target.decode(window([0x62, 0xF2, 0x7D, 0x48, 0xC8, 0xCA]),
                            0x1000)
        self.assertEqual(row.op, "vexp2ps")
        machine.step(row)
        got = [struct.unpack("<f", ((machine.zmm[1] >> (32 * i))
               & 0xFFFFFFFF).to_bytes(4, "little"))[0] for i in range(4)]
        self.assertEqual(got, [1.0, 2.0, 4.0, 0.5])

if __name__ == "__main__":
    unittest.main()
