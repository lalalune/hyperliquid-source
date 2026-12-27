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

class VzeroTests(unittest.TestCase):
    def test_vzeroupper_keeps_low(self):
        machine = make()
        machine.xmm[3] = 0x0123456789ABCDEF
        row = target.decode(window([0xC5, 0xF8, 0x77]), 0x1000)
        self.assertEqual(row.op, "vzeroupper")
        machine.step(row)
        self.assertEqual(machine.xmm[3], 0x0123456789ABCDEF)
    def test_vzeroall(self):
        machine = make()
        machine.xmm[3] = 0x0123456789ABCDEF
        machine.xmm[15] = 7
        machine.step(target.decode(window([0xC5, 0xFC, 0x77]), 0x1000))
        self.assertEqual(machine.xmm, [0] * 16)

if __name__ == "__main__":
    unittest.main()
