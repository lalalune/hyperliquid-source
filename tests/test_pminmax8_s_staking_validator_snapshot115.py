import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_validator_snapshot115 as target  # noqa: E402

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

class Pminmax8Tests(unittest.TestCase):
    def test_pminsb_pmaxsb(self):
        machine = make()
        machine.xmm[0] = pack([0x80, 5, 0x7F] + [0] * 13, 1)
        machine.xmm[1] = pack([0x7F, 0xFB, 0x80] + [0] * 13, 1)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x38, 0xC1]), 0x1000)
        self.assertEqual((row.op, row.cc), ("pminsb", 0x38))
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1),
                         [0x80, 0xFB, 0x80] + [0] * 13)
        machine.xmm[0] = pack([0x80, 5, 0x7F] + [0] * 13, 1)
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x3C, 0xC1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 1),
                         [0x7F, 5, 0x7F] + [0] * 13)

    def test_unsigned_and_dword_forms(self):
        machine = make()
        machine.xmm[0] = pack([0xFFFF, 3, 0, 0, 0, 0, 0, 0], 2)
        machine.xmm[1] = pack([1, 0xFFFE, 0, 0, 0, 0, 0, 0], 2)
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x3A, 0xC1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 2), [1, 3, 0, 0, 0, 0, 0, 0])
        machine.xmm[0] = pack([0xFFFFFFFF, 3, 0, 0], 4)
        machine.xmm[1] = pack([1, 0xFFFFFFFE, 0, 0], 4)
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x3F, 0xC1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4),
                         [0xFFFFFFFF, 0xFFFFFFFE, 0, 0])
        machine.xmm[0] = pack([0x80000000, 5, 0, 0], 4)
        machine.xmm[1] = pack([0x7FFFFFFF, 0xFFFFFFFB, 0, 0], 4)
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x39, 0xC1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4),
                         [0x80000000, 0xFFFFFFFB, 0, 0])

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x38, 0xC1]), 0x1000)

if __name__ == "__main__":
    unittest.main()
