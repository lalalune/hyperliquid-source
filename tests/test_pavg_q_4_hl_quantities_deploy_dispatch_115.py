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

class PavgTests(unittest.TestCase):
    def test_pavgb_rounds_up(self):
        machine = make()
        machine.xmm[1] = pack([0, 10, 255] + [0] * 13, 1)
        machine.xmm[2] = pack([1, 11, 255] + [0] * 13, 1)
        row = target.decode(window([0x66, 0x0F, 0xE0, 0xCA]), 0x1000)
        self.assertEqual(row.op, "pavgb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:3], [1, 11, 255])
    def test_psadbw(self):
        machine = make()
        machine.xmm[1] = pack([10, 0] + [0] * 6 + [0, 30] + [0] * 6, 1)
        machine.xmm[2] = pack([3, 4] + [0] * 6 + [5, 10] + [0] * 6, 1)
        machine.step(target.decode(window([0x66, 0x0F, 0xF6, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8), [11, 25])

if __name__ == "__main__":
    unittest.main()
