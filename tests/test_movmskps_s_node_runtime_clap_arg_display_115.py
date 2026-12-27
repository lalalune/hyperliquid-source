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

class MovmskpsTests(unittest.TestCase):
    def test_collects_sign_bits(self):
        machine = make()
        machine.xmm[2] = pack([0x80000000, 0x7FFFFFFF,
                               0xFFFFFFFF, 0], 4)
        row = target.decode(window([0x0F, 0x50, 0xCA]), 0x1000)
        self.assertEqual(row.op, "movmskps")
        machine.step(row)
        self.assertEqual(machine.regs[1], 0b0101)

    def test_memory_operand_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x50, 0x08]), 0x1000)

if __name__ == "__main__":
    unittest.main()
