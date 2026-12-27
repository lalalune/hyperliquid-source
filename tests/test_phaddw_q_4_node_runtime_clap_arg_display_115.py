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

class PhaddwTests(unittest.TestCase):
    def test_phaddw_phsubw(self):
        machine = make()
        machine.xmm[1] = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        machine.xmm[2] = pack([10, 20, 30, 40, 50, 60, 70, 80], 2)
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0x01, 0xCA]), 0x1000)
        self.assertEqual(row.op, "phaddw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [3, 7, 11, 15, 30, 70, 110, 150])
        machine.xmm[1] = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x05, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF,
                          0xFFF6, 0xFFF6, 0xFFF6, 0xFFF6])

    def test_phaddsw_saturates(self):
        machine = make()
        machine.xmm[1] = pack([0x7FFF, 0x7FFF] + [0] * 6, 2)
        machine.xmm[2] = pack([0x8000, 0x8000] + [0] * 6, 2)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x03, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 2)[:5],
                         [0x7FFF, 0, 0, 0, 0x8000])

if __name__ == "__main__":
    unittest.main()
