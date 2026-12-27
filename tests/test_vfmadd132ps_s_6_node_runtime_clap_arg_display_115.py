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

class Vfmadd132psTests(unittest.TestCase):
    def test_packed_fma_forms(self):
        machine = make()
        machine.xmm[1] = pack([f32(2)] * 4, 4)
        machine.xmm[2] = pack([f32(x) for x in (10, 20, 30, 40)], 4)
        cases = ((0x98, [12, 24, 36, 48]), (0xA8, [12, 42, 92, 162]),
                 (0xB8, [21, 42, 63, 84]), (0x96, [-8, 24, -24, 48]),
                 (0x97, [12, -16, 36, -32]), (0x9A, [-8, -16, -24, -32]),
                 (0x9C, [8, 16, 24, 32]), (0x9E, [-12, -24, -36, -48]))
        for opcode, expected in cases:
            machine.xmm[0] = pack([f32(x) for x in (1, 2, 3, 4)], 4)
            row = target.decode(
                window([0xC4, 0xE2, 0x69, opcode, 0xC1]), 0x1000)
            self.assertTrue(row.op.startswith("vf"))
            machine.step(row)
            self.assertEqual(lanes(machine.xmm[0], 4),
                             [f32(x) for x in expected])
        machine.xmm[0] = pack([f64(1), f64(2)], 8)
        machine.xmm[1] = pack([f64(2), f64(2)], 8)
        machine.xmm[2] = pack([f64(10), f64(20)], 8)
        row = target.decode(window([0xC4, 0xE2, 0xE9, 0x98, 0xC1]), 0x1000)
        self.assertEqual(row.op, "vfmadd132pd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 8), [f64(12), f64(24)])

if __name__ == "__main__":
    unittest.main()
