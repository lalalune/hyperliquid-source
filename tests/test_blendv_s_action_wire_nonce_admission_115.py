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

class BlendvTests(unittest.TestCase):
    def test_blendvps(self):
        machine = make()
        machine.xmm[0] = pack([0, 0x80000000, 0, 0xFFFFFFFF], 4)
        machine.xmm[1] = pack([10, 11, 12, 13], 4)
        machine.xmm[2] = pack([20, 21, 22, 23], 4)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x14, 0xCA]), 0x1000)
        self.assertEqual(row.op, "blendvps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [10, 21, 12, 23])

    def test_blendvpd_and_pblendvb(self):
        machine = make()
        machine.xmm[0] = pack([0x8000000000000000, 0], 8)
        machine.xmm[1] = pack([10, 11], 8)
        machine.xmm[2] = pack([20, 21], 8)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x15, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8), [20, 11])
        machine.xmm[0] = pack([0x80, 0] + [0] * 14, 1)
        machine.xmm[1] = pack(list(range(16)), 1)
        machine.xmm[2] = pack(list(range(100, 116)), 1)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x10, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 1),
                         [100] + list(range(1, 16)))

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x14, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
