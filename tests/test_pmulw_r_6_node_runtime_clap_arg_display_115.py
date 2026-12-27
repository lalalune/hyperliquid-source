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
            for shift in range(0, 128, 8 * size)]

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

def f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]

def f64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]

class PmulwTests(unittest.TestCase):
    def test_pmullw_and_pmulhw(self):
        machine = make()
        machine.xmm[1] = pack([0xFFFF, 0x4000] + [0] * 6, 2)
        machine.xmm[2] = pack([2, 4] + [0] * 6, 2)
        row = target.decode(window([0x66, 0x0F, 0xD5, 0xCA]), 0x1000)
        self.assertEqual(row.op, "pmullw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2)[:2], [0xFFFE, 0])
        machine.xmm[1] = pack([0xFFFF, 0x4000] + [0] * 6, 2)
        machine.step(target.decode(window([0x66, 0x0F, 0xE5, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 2)[:2], [0xFFFF, 1])
    def test_pmuludq_and_pmaddwd(self):
        machine = make()
        machine.xmm[1] = pack([0xFFFFFFFF, 9, 3, 9], 4)
        machine.xmm[2] = pack([2, 9, 4, 9], 4)
        machine.step(target.decode(window([0x66, 0x0F, 0xF4, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8), [0x1FFFFFFFE, 12])
        machine.xmm[1] = pack([0xFFFF, 2] + [0] * 6, 2)
        machine.xmm[2] = pack([3, 4] + [0] * 6, 2)
        machine.step(target.decode(window([0x66, 0x0F, 0xF5, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4)[0], 5)

if __name__ == "__main__":
    unittest.main()
