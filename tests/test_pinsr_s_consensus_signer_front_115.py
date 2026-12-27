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

class PinsrTests(unittest.TestCase):
    def test_pinsrb_pextrb(self):
        machine = make()
        machine.xmm[0] = pack(list(range(16)), 1)
        machine.regs[1] = 0xAB
        row = target.decode(window([0x66, 0x0F, 0x3A, 0x20, 0xC1, 5]), 0x1000)
        self.assertEqual((row.op, row.target), ("pinsrb", 5))
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1)[5], 0xAB)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x14, 0xC2, 5]), 0x1000))
        self.assertEqual(machine.regs[2] & 0xFF, 0xAB)

    def test_pinsrd_pextrd(self):
        machine = make()
        machine.xmm[0] = pack([10, 11, 12, 13], 4)
        machine.regs[1] = 99
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x22, 0xC1, 2]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4), [10, 11, 99, 13])
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x16, 0xC2, 3]), 0x1000))
        self.assertEqual(machine.regs[2] & 0xFFFFFFFF, 13)

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x3A, 0x20, 0xC1, 0]), 0x1000)

if __name__ == "__main__":
    unittest.main()
