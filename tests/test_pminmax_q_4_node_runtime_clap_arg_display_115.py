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

class PminmaxTests(unittest.TestCase):
    def test_pminub_pmaxub(self):
        machine = make()
        machine.xmm[1] = pack([3, 200] + [0] * 14, 1)
        machine.xmm[2] = pack([9, 100] + [0] * 14, 1)
        row = target.decode(window([0x66, 0x0F, 0xDA, 0xCA]), 0x1000)
        self.assertEqual(row.op, "pminub")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:2], [3, 100])
        machine.xmm[1] = pack([3, 200] + [0] * 14, 1)
        machine.step(target.decode(window([0x66, 0x0F, 0xDE, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 1)[:2], [9, 200])
    def test_pminsw_signed(self):
        machine = make()
        machine.xmm[1] = pack([0xFFFF, 5] + [0] * 6, 2)
        machine.xmm[2] = pack([1, 0xFFFE] + [0] * 6, 2)
        machine.step(target.decode(window([0x66, 0x0F, 0xEA, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 2)[:2], [0xFFFF, 0xFFFE])

if __name__ == "__main__":
    unittest.main()
