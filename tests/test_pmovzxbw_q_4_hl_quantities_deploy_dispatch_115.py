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

class PmovzxbwTests(unittest.TestCase):
    def test_pmovzxbw(self):
        machine = make()
        machine.xmm[2] = pack([1, 2, 3, 4, 5, 6, 7, 0xFF] + [9] * 8, 1)
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0x30, 0xCA]), 0x1000)
        self.assertEqual(row.op, "pmovzxbw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [1, 2, 3, 4, 5, 6, 7, 0xFF])

    def test_pmovzxbd_and_pmovzxdq(self):
        machine = make()
        machine.xmm[2] = pack([0x80, 0xFF, 1, 2] + [0] * 12, 1)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x31, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [0x80, 0xFF, 1, 2])
        machine.xmm[2] = pack([0xFFFFFFFF, 7, 9, 9], 4)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x35, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8), [0xFFFFFFFF, 7])

if __name__ == "__main__":
    unittest.main()
