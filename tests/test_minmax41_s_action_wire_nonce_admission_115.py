import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as target  # noqa: E402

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

class MinMax41Tests(unittest.TestCase):
    def test_pminsb_pmaxsb(self):
        machine = make()
        machine.xmm[1] = pack([(-5) & 0xFF, 3] + [0] * 14, 1)
        machine.xmm[2] = pack([2, (-1) & 0xFF] + [0] * 14, 1)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x38, 0xCA]), 0x1000)
        self.assertEqual(row.op, "pminsb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1)[:2], [0xFB, 0xFF])
        machine.xmm[1] = pack([(-5) & 0xFF, 3] + [0] * 14, 1)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x3C, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 1)[:2], [2, 3])

    def test_unsigned_word_and_dword(self):
        machine = make()
        machine.xmm[1] = pack([0xFFFF, 5] + [0] * 6, 2)
        machine.xmm[2] = pack([1, 9] + [0] * 6, 2)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x3A, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 2)[:2], [1, 5])
        machine.xmm[1] = pack([0xFFFFFFFF, 5, 0, 0], 4)
        machine.xmm[2] = pack([1, 9, 0, 0], 4)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x3F, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4)[:2], [0xFFFFFFFF, 9])

    def test_signed_dword(self):
        machine = make()
        machine.xmm[1] = pack([(-2) & 0xFFFFFFFF, 5, 0, 0], 4)
        machine.xmm[2] = pack([1, 9, 0, 0], 4)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x39, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4)[:2],
                         [0xFFFFFFFE, 5])

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x38, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
