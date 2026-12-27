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

class Bf16Tests(unittest.TestCase):
    def test_dot_and_convert(self):
        machine = make()
        machine.xmm[1] = pack([f32(10)] * 4, 4)
        machine.xmm[2] = pack([0x3F80, 0x4000, 0x4040, 0x4080], 2)
        machine.xmm[3] = pack([0x3F80] * 4, 2)
        row = target.decode(window([0x62, 0xF2, 0x6E, 0x08, 0x52, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vdpbf16ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(13), f32(17), f32(10), f32(10)])
        machine.xmm[3] = pack([f32(1), f32(2), f32(3), f32(4)], 4)
        row = target.decode(window([0x62, 0xF2, 0x7E, 0x08, 0x72, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vcvtneps2bf16")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [0x3F80, 0x4000, 0x4040, 0x4080, 0, 0, 0, 0])
        machine.xmm[2] = pack([f32(5), f32(6), f32(7), f32(8)], 4)
        row = target.decode(window([0x62, 0xF2, 0x6F, 0x08, 0x72, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vcvtne2ps2bf16")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [0x3F80, 0x4000, 0x4040, 0x4080,
                          0x40A0, 0x40C0, 0x40E0, 0x4100])

if __name__ == "__main__":
    unittest.main()
