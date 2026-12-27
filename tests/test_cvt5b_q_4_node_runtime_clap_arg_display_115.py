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

class Cvt5bTests(unittest.TestCase):
    def test_cvtdq2ps(self):
        machine = make()
        machine.xmm[2] = pack([1, 0xFFFFFFFF, 16777217, 0x80000000], 4)
        row = target.decode(window([0x0F, 0x5B, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvtdq2ps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [f32(1.0), f32(-1.0), f32(16777216.0),
                          f32(-2147483648.0)])

    def test_cvtps2dq_rounds_and_cvttps2dq_truncates(self):
        machine = make()
        machine.xmm[2] = pack(
            [f32(1.5), f32(2.5), f32(-1.9), f32(float("nan"))], 4)
        row = target.decode(window([0x66, 0x0F, 0x5B, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvtps2dq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [2, 2, 0xFFFFFFFE, 0x80000000])
        machine.step(target.decode(
            window([0xF3, 0x0F, 0x5B, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [1, 2, 0xFFFFFFFF, 0x80000000])

if __name__ == "__main__":
    unittest.main()
