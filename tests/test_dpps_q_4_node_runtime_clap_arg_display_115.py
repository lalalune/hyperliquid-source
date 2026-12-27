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

class DppsTests(unittest.TestCase):
    def test_dppd(self):
        machine = make()
        machine.xmm[1] = pack([f64(2.0), f64(3.0)], 8)
        machine.xmm[2] = pack([f64(4.0), f64(5.0)], 8)
        row = target.decode(window([0x66, 0x0F, 0x3A, 0x41, 0xCA, 0x33]), 0x1000)
        self.assertEqual(row.op, "dppd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [f64(23.0), f64(23.0)])
    def test_pclmulqdq(self):
        machine = make()
        machine.xmm[1] = pack([0b1011, 0], 8)
        machine.xmm[2] = pack([0b101, 0], 8)
        machine.step(target.decode(window([0x66, 0x0F, 0x3A, 0x44, 0xCA, 0]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8), [0b111111, 0])

if __name__ == "__main__":
    unittest.main()
