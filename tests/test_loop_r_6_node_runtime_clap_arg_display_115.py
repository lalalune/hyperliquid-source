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

class LoopTests(unittest.TestCase):
    def test_loop_decrements_and_branches(self):
        machine = make()
        machine.regs[1] = 2
        row = target.decode(window([0xE2, 0xFE]), 0x1000)
        self.assertEqual(row.op, "loop")
        self.assertEqual(machine.step(row), 0x1000)
        self.assertEqual(machine.regs[1], 1)
        self.assertEqual(machine.step(row), 0x1002)
        self.assertEqual(machine.regs[1], 0)
    def test_loopne_and_jrcxz(self):
        machine = make()
        machine.regs[1] = 3
        machine.zf = True
        row = target.decode(window([0xE0, 0xFE]), 0x1000)
        self.assertEqual(machine.step(row), 0x1002)
        machine.regs[1] = 0
        self.assertEqual(machine.step(target.decode(window([0xE3, 0x05]), 0x1000)), 0x1007)

if __name__ == "__main__":
    unittest.main()
