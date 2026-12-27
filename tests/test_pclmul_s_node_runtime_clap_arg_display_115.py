import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target  # noqa: E402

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

class PclmulTests(unittest.TestCase):
    def test_low_halves(self):
        machine = make()
        machine.xmm[1] = pack([0b1011, 0xFFFF], 8)
        machine.xmm[2] = pack([0b101, 0xFFFF], 8)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x44, 0xCA, 0x00]), 0x1000)
        self.assertEqual((row.op, row.target), ("pclmulqdq", 0))
        machine.step(row)
        self.assertEqual(machine.xmm[1], 0b100111)

    def test_high_halves_and_carry_into_high_qword(self):
        machine = make()
        machine.xmm[1] = pack([0, 1 << 63], 8)
        machine.xmm[2] = pack([0, 0b10], 8)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x44, 0xCA, 0x11]), 0x1000))
        self.assertEqual(machine.xmm[1], 1 << 64)

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x3A, 0x44, 0xCA, 0]), 0x1000)

if __name__ == "__main__":
    unittest.main()
