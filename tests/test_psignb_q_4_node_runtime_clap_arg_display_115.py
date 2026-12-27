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

class PsignbTests(unittest.TestCase):
    def test_psignb(self):
        machine = make()
        machine.xmm[1] = pack([5, 0xFB, 7, 0x80] + [0] * 12, 1)
        machine.xmm[2] = pack([1, 1, 0, 0xFF] + [0] * 12, 1)
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0x08, 0xCA]), 0x1000)
        self.assertEqual(row.op, "psignb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:4],
                         [5, 0xFB, 0, 0x80])

    def test_pabsb_pabsw(self):
        machine = make()
        machine.xmm[2] = pack([0x80, 0xFF, 3] + [0] * 13, 1)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x1C, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 1)[:3], [0x80, 1, 3])
        machine.xmm[2] = pack([0x8000, 0xFFFF, 3] + [0] * 5, 2)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x1D, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 2)[:3], [0x8000, 1, 3])

if __name__ == "__main__":
    unittest.main()
