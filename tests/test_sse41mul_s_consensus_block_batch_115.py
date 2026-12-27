import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import consensus_block_batch_115 as target  # noqa: E402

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

class Sse41MulTests(unittest.TestCase):
    def test_pmuldq_uses_even_dword_lanes(self):
        machine = make()
        machine.xmm[1] = pack([3, 100, (-2) & ((1 << 32) - 1), 100], 4)
        machine.xmm[2] = pack([7, 100, 5, 100], 4)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x28, 0xCA]),
                            0x1000)
        self.assertEqual(row.op, "pmuldq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8),
                         [21, (-10) & ((1 << 64) - 1)])

    def test_pcmpeqq_and_pmulld(self):
        machine = make()
        machine.xmm[1] = pack([9, 8], 8)
        machine.xmm[2] = pack([9, 7], 8)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x29, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8), [(1 << 64) - 1, 0])
        machine.xmm[1] = pack([0x10000, 3, (-1) & ((1 << 32) - 1), 2], 4)
        machine.xmm[2] = pack([0x10000, 4, 5, 6], 4)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x40, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0, 12, (-5) & ((1 << 32) - 1), 12])

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x28, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
