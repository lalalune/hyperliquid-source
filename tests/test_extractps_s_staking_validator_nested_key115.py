import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_validator_nested_key115 as target  # noqa: E402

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

class ExtractpsTests(unittest.TestCase):
    def test_extract_lanes(self):
        machine = make()
        machine.xmm[1] = pack([10, 11, 12, 13], 4)
        row = target.decode(window([0x66, 0x0F, 0x3A, 0x17, 0xC8, 2]), 0x1000)
        self.assertEqual((row.op, row.target), ("extractps", 2))
        machine.step(row)
        self.assertEqual(machine.regs[0] & 0xFFFFFFFF, 12)
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x17, 0xC8, 0xFF]), 0x1000))
        self.assertEqual(machine.regs[0] & 0xFFFFFFFF, 13)

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x3A, 0x17, 0xC8, 0]), 0x1000)

if __name__ == "__main__":
    unittest.main()
