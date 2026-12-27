import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_blake2f_compress115 as target  # noqa: E402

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

class PhsubTests(unittest.TestCase):
    def test_phsubw(self):
        row = target.decode(window([0x66, 0x0F, 0x38, 0x05, 0xC1]), 0x1000)
        self.assertEqual((row.op, row.width), ("phsubw", 16))
        machine = make()
        machine.xmm[0] = pack([1, -2, 3, -4, 5, -6, 7, -8], 2)
        machine.xmm[1] = pack([10, 20, 30, 40, 50, 60, 70, 80], 2)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2),
                         [pack([value], 2)
                          for value in (3, 7, 11, 15, -10, -10, -10, -10)])

    def test_phsubd(self):
        machine = make()
        machine.xmm[0] = pack([5, -7, 100, -100], 4)
        machine.xmm[1] = pack([1, 2, 3, 4], 4)
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x06, 0xC1]), 0x1000))
        self.assertEqual(machine.xmm[0], pack([12, 200, -1, -1], 4))

    def test_phsubsw_saturates(self):
        machine = make()
        machine.xmm[0] = pack([0x7FFF, -1, -0x8000, 1, 0, 0, 0, 0], 2)
        machine.xmm[1] = 0
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x07, 0xC1]), 0x1000))
        self.assertEqual(machine.xmm[0],
                         pack([0x7FFF, -0x8000, 0, 0, 0, 0, 0, 0], 2))

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x05, 0xC1]), 0x1000)

if __name__ == "__main__":
    unittest.main()
