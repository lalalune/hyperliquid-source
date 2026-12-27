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
            for shift in range(0, 8 * 32, 8 * size)]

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

class Vex128Tests(unittest.TestCase):
    def test_vxorps_and_vaddpd(self):
        machine = make()
        machine.xmm[2] = pack([f32(1.5), f32(2.5), f32(3.5), f32(4.5)], 4)
        machine.xmm[3] = pack([f32(0.5), f32(0.5), f32(0.5), f32(0.5)], 4)
        row = target.decode(window([0xC5, 0xE8, 0x57, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vxorps")
        machine.step(row)
        self.assertEqual(machine.xmm[1], machine.xmm[2] ^ machine.xmm[3])
        machine.xmm[2] = pack([f64(1.25), f64(2.75)], 8)
        machine.xmm[3] = pack([f64(0.75), f64(0.25)], 8)
        machine.step(target.decode(window([0xC5, 0xE9, 0x58, 0xCB]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8)[:2], [f64(2.0), f64(3.0)])
    def test_vmovaps_load_and_vmovups_store(self):
        machine = make()
        machine.memory = Mem({0x2000: pack([11, 22, 33, 44], 4)})
        machine.regs[0] = 0x2000
        row = target.decode(window([0xC5, 0xF8, 0x28, 0x08]), 0x1000)
        self.assertEqual(row.op, "vmovaps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[:4], [11, 22, 33, 44])
        machine.regs[0] = 0x3000
        machine.step(target.decode(window([0xC5, 0xF8, 0x11, 0x08]), 0x1000))
        self.assertEqual(machine.memory.store[0x3000], pack([11, 22, 33, 44], 4))
    def test_ymm_vaddps_and_upper_zeroing(self):
        machine = make()
        machine.ymm = [0] * 16
        machine.ymm[2] = pack([f32(float(i)) for i in range(8)], 4)
        machine.ymm[3] = pack([f32(10.0)] * 8, 4)
        machine.xmm[2] = machine.ymm[2] & ((1 << 128) - 1)
        machine.xmm[3] = machine.ymm[3] & ((1 << 128) - 1)
        machine.step(target.decode(window([0xC5, 0xEC, 0x58, 0xCB]), 0x1000))
        self.assertEqual(lanes(machine.ymm[1], 4),
                         [f32(10.0 + i) for i in range(8)])
        self.assertEqual(machine.xmm[1], machine.ymm[1] & ((1 << 128) - 1))
        machine.step(target.decode(window([0xC5, 0xE8, 0x57, 0xCB]), 0x1000))
        self.assertEqual(machine.ymm[1], machine.xmm[1])

if __name__ == "__main__":
    unittest.main()
