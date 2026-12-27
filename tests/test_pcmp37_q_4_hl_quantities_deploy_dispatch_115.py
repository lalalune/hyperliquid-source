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

class Pcmp37Tests(unittest.TestCase):
    def test_pcmpgtq_pcmpeqq(self):
        machine = make()
        machine.xmm[1] = pack([5, 0xFFFFFFFFFFFFFFFF], 8)
        machine.xmm[2] = pack([4, 1], 8)
        row = target.decode(
            window([0x66, 0x0F, 0x38, 0x37, 0xCA]), 0x1000)
        self.assertEqual(row.op, "pcmpgtq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8),
                         [0xFFFFFFFFFFFFFFFF, 0])
        machine.xmm[1] = pack([5, 6], 8)
        machine.xmm[2] = pack([5, 7], 8)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x29, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8),
                         [0xFFFFFFFFFFFFFFFF, 0])

    def test_pmuldq_packusdw(self):
        machine = make()
        machine.xmm[1] = pack([0xFFFFFFFE, 9, 3, 9], 4)
        machine.xmm[2] = pack([4, 9, 0xFFFFFFFF, 9], 4)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x28, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8),
                         [0xFFFFFFFFFFFFFFF8, 0xFFFFFFFFFFFFFFFD])
        machine.xmm[1] = pack([0xFFFFFFFF, 0x10000, 5, 0], 4)
        machine.xmm[2] = pack([0x7FFFFFFF, 2, 0, 0], 4)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x2B, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [0, 0xFFFF, 5, 0, 0xFFFF, 2, 0, 0])

if __name__ == "__main__":
    unittest.main()
