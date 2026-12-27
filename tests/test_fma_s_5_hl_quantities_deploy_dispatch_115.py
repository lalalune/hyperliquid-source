import math, pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target  # noqa: E402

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

class FmaTests(unittest.TestCase):
    def test_132ps_dest_times_rm_plus_vvvv(self):
        machine = make()
        machine.xmm[1] = pack([f32(2.0), f32(3.0), f32(4.0), f32(5.0)], 4)
        machine.xmm[2] = pack([f32(10.0)] * 4, 4)
        machine.xmm[3] = pack([f32(1.0), f32(2.0), f32(3.0), f32(4.0)], 4)
        row = target.decode(window([0xC4, 0xE2, 0x69, 0x98, 0xCB]), 0x1000)
        self.assertEqual(row.op, "vfmadd132ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4)[:4],
                         [f32(12.0), f32(16.0), f32(22.0), f32(30.0)])
    def test_213pd_and_231ps_operand_roles(self):
        machine = make()
        machine.xmm[1] = pack([f64(3.0), f64(4.0)], 8)
        machine.xmm[2] = pack([f64(2.0), f64(5.0)], 8)
        machine.xmm[3] = pack([f64(10.0), f64(20.0)], 8)
        machine.step(target.decode(window([0xC4, 0xE2, 0xE9, 0xA8, 0xCB]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8)[:2], [f64(16.0), f64(40.0)])
        machine.xmm[1] = pack([f32(100.0)] * 4, 4)
        machine.xmm[2] = pack([f32(2.0), f32(3.0), f32(4.0), f32(5.0)], 4)
        machine.xmm[3] = pack([f32(1.0), f32(2.0), f32(3.0), f32(4.0)], 4)
        machine.step(target.decode(window([0xC4, 0xE2, 0x69, 0xB8, 0xCB]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4)[:4],
                         [f32(102.0), f32(106.0), f32(112.0), f32(120.0)])

if __name__ == "__main__":
    unittest.main()
