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

class PsignTests(unittest.TestCase):
    def test_psignb(self):
        machine = make()
        machine.xmm[0] = pack([5, 5, 5, 0x80] + [1] * 12, 1)
        machine.xmm[1] = pack([0xFF, 0, 1, 0xFF] + [1] * 12, 1)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x08, 0xC1]), 0x1000)
        self.assertEqual((row.op, row.width), ("psignb", 16))
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1),
                         [0xFB, 0, 5, 0x80] + [1] * 12)

    def test_psignw_and_psignd(self):
        machine = make()
        machine.xmm[0] = pack([100, 100, 100, 100, 0, 0, 0, 0], 2)
        machine.xmm[1] = pack([0xFFFF, 0, 7, 0x8000, 0, 0, 0, 0], 2)
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x09, 0xC1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 2),
                         [pack([-100], 2), 0, 100, pack([-100], 2), 0, 0, 0, 0])
        machine.xmm[0] = pack([9, 9, 9, 9], 4)
        machine.xmm[1] = pack([0xFFFFFFFF, 0, 3, 0x80000000], 4)
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x0A, 0xC1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4),
                         [pack([-9], 4), 0, 9, pack([-9], 4)])

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x08, 0xC1]), 0x1000)

if __name__ == "__main__":
    unittest.main()
