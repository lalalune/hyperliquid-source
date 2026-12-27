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

class PackMin41Tests(unittest.TestCase):
    def test_packusdw_saturates(self):
        machine = make()
        machine.xmm[1] = pack([5, (-3) & ((1 << 32) - 1), 70000, 0], 4)
        machine.xmm[2] = pack([65535, 65536, 1, (-1) & ((1 << 32) - 1)], 4)
        row = target.decode(window([0x66, 0x0F, 0x38, 0x2B, 0xCA]),
                            0x1000)
        self.assertEqual(row.op, "packusdw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [5, 0, 65535, 0, 65535, 65535, 1, 0])

    def test_phminposuw_first_index(self):
        machine = make()
        machine.xmm[1] = pack([1] * 8, 2)
        machine.xmm[2] = pack([9, 4, 7, 4, 8, 6, 5, 10], 2)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x38, 0x41, 0xCA]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [4, 1, 0, 0, 0, 0, 0, 0])

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x2B, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
