import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import consensus_signer_front_115 as target  # noqa: E402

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

class PshufbPalignrTests(unittest.TestCase):
    def test_pshufb_selects_and_zeroes(self):
        row = target.decode(window([0x66, 0x0F, 0x38, 0x00, 0xC1]), 0x1000)
        self.assertEqual((row.op, row.width), ("pshufb", 16))
        machine = make()
        machine.xmm[1] = pack(list(range(16)), 1)
        machine.xmm[0] = pack([15, 0, 0x80, 3] + [0xFF] * 12, 1)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1), [15, 0, 0, 3] + [0] * 12)

    def test_palignr_shifts_concatenation(self):
        machine = make()
        machine.xmm[0] = pack(list(range(16, 32)), 1)
        machine.xmm[1] = pack(list(range(16)), 1)
        row = target.decode(window([0x66, 0x0F, 0x3A, 0x0F, 0xC1, 4]), 0x1000)
        self.assertEqual((row.op, row.target), ("palignr", 4))
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1), list(range(4, 20)))
        machine.xmm[0] = pack(list(range(16, 32)), 1)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x0F, 0xC1, 16]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 1), list(range(16, 32)))
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x0F, 0xC1, 32]), 0x1000))
        self.assertEqual(machine.xmm[0], 0)

    def test_bare_forms_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x00, 0xC1]), 0x1000)
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x3A, 0x0F, 0xC1, 4]), 0x1000)

if __name__ == "__main__":
    unittest.main()
