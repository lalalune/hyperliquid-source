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

class PmulhrswTests(unittest.TestCase):
    def test_pmulhrsw(self):
        machine = make()
        machine.xmm[1] = pack([0x4000, 0x8000, 0x7FFF, 0] + [0] * 4, 2)
        machine.xmm[2] = pack([0x4000, 0x8000, 2, 0x7FFF] + [0] * 4, 2)
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0x0B, 0xCA]), 0x1000)
        self.assertEqual(row.op, "pmulhrsw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2)[:4],
                         [0x2000, 0x7FFF, 2, 0])

    def test_pmaddubsw(self):
        machine = make()
        machine.xmm[1] = pack([255, 255, 10, 20] + [0] * 12, 1)
        machine.xmm[2] = pack([127, 127, 0xFE, 3] + [0] * 12, 1)
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0x04, 0xCA]), 0x1000)
        self.assertEqual(row.op, "pmaddubsw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2)[:2],
                         [0x7FFF, 40])

if __name__ == "__main__":
    unittest.main()
