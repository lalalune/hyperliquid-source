import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re007_oracle_dispatch_115 as target  # noqa: E402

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

class RoundTests(unittest.TestCase):
    def test_roundps_modes(self):
        machine = make()
        machine.xmm[1] = pack([0x3FC00000, 0xBFC00000, 0x40200000,
                               0xC0200000], 4)
        row = target.decode(window([0x66, 0x0F, 0x3A, 0x08, 0xC1, 0]), 0x1000)
        self.assertEqual((row.op, row.target), ("roundps", 0))
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 4),
                         [0x40000000, 0xC0000000, 0x40000000, 0xC0000000])
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x08, 0xC1, 1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4),
                         [0x3F800000, 0xC0000000, 0x40000000, 0xC0400000])
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x08, 0xC1, 3]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4),
                         [0x3F800000, 0xBF800000, 0x40000000, 0xC0000000])

    def test_roundpd_and_scalar_preserve(self):
        machine = make()
        machine.xmm[1] = pack([0x3FF8000000000000, 0xBFF8000000000000], 8)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x09, 0xC1, 2]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 8),
                         [0x4000000000000000, 0xBFF0000000000000])
        machine.xmm[0] = pack([0x11111111, 0x22222222, 0x33333333,
                               0x44444444], 4)
        machine.xmm[1] = 0x3FC00000
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x0A, 0xC1, 0]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4),
                         [0x40000000, 0x22222222, 0x33333333, 0x44444444])
        machine.xmm[0] = pack([0x5555555555555555, 0x6666666666666666], 8)
        machine.xmm[1] = 0xBFF8000000000000
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x0B, 0xC1, 1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 8),
                         [0xC000000000000000, 0x6666666666666666])

    def test_bare_and_reserved_forms_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x3A, 0x08, 0xC1, 0]), 0x1000)
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x66, 0x0F, 0x3A, 0x08, 0xC1, 0x08]), 0x1000)

if __name__ == "__main__":
    unittest.main()
