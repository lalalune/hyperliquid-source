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

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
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

class RsqrtTests(unittest.TestCase):
    def test_rsqrtps_rcpps_exact_points(self):
        machine = make()
        machine.xmm[2] = pack([f32(4.0), f32(1.0), f32(0.25), f32(16.0)], 4)
        row = target.decode(window([0x0F, 0x52, 0xCA]), 0x1000)
        self.assertEqual(row.op, "rsqrtps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [f32(0.5), f32(1.0), f32(2.0), f32(0.25)])
        machine.xmm[2] = pack([f32(2.0), f32(4.0), f32(1.0), f32(0.5)], 4)
        machine.step(target.decode(window([0x0F, 0x53, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [f32(0.5), f32(0.25), f32(1.0), f32(2.0)])
    def test_rsqrtss_preserves_upper(self):
        machine = make()
        machine.xmm[1] = pack([0, 0x11111111, 0x22222222, 0x33333333], 4)
        machine.xmm[2] = pack([f32(4.0), 0, 0, 0], 4)
        machine.step(target.decode(window([0xF3, 0x0F, 0x52, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [f32(0.5), 0x11111111, 0x22222222, 0x33333333])

if __name__ == "__main__":
    unittest.main()
