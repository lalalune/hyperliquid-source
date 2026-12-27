import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_storage_owned_home_path_115 as target  # noqa: E402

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

class DpTests(unittest.TestCase):
    def test_dpps_masks(self):
        machine = make()
        machine.xmm[0] = pack([0x3F800000, 0x40000000, 0x40400000,
                               0x40800000], 4)
        machine.xmm[1] = pack([0x40800000, 0x40400000, 0x40000000,
                               0x3F800000], 4)
        row = target.decode(window([0x66, 0x0F, 0x3A, 0x40, 0xC1, 0xF1]), 0x1000)
        self.assertEqual((row.op, row.target), ("dpps", 0xF1))
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 4), [0x41A00000, 0, 0, 0])
        machine.xmm[0] = pack([0x3F800000, 0x40000000, 0x40400000,
                               0x40800000], 4)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x40, 0xC1, 0x31]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4), [0x41200000, 0, 0, 0])

    def test_dppd_broadcast(self):
        machine = make()
        machine.xmm[0] = pack([0x3FF0000000000000, 0x4000000000000000], 8)
        machine.xmm[1] = pack([0x4008000000000000, 0x4010000000000000], 8)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x41, 0xC1, 0x33]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 8),
                         [0x4021000000000000, 0x4021000000000000])

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x3A, 0x40, 0xC1, 0xFF]), 0x1000)

if __name__ == "__main__":
    unittest.main()
