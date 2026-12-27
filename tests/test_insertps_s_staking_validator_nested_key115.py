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

class InsertpsExtractpsTests(unittest.TestCase):
    def test_insertps_lane_and_zero_mask(self):
        machine = make()
        machine.xmm[0] = pack([10, 11, 12, 13], 4)
        machine.xmm[1] = pack([20, 21, 22, 23], 4)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x21, 0xC1, 0b10011000]), 0x1000)
        self.assertEqual((row.op, row.target), ("insertps", 0b10011000))
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 4), [10, 22, 12, 0])

    def test_insertps_memory_source(self):
        machine = make_mem()
        machine.memory.write(target.HEAP_BASE, 4, 0xDEADBEEF)
        machine.xmm[0] = pack([10, 11, 12, 13], 4)
        machine.regs[target.RAX] = target.HEAP_BASE
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x21, 0x00, 0]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4),
                         [0xDEADBEEF, 11, 12, 13])

    def test_extractps_register_and_memory(self):
        machine = make_mem()
        machine.xmm[1] = pack([20, 21, 22, 23], 4)
        machine.regs[target.RAX] = 0xFFFFFFFFFFFFFFFF
        row = target.decode(window([0x66, 0x0F, 0x3A, 0x17, 0xC8, 2]), 0x1000)
        self.assertEqual(row.op, "extractps")
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX], 22)
        machine.regs[target.RBX] = target.HEAP_BASE
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x17, 0x0B, 3]), 0x1000))
        self.assertEqual(machine.memory.read(target.HEAP_BASE, 4), 23)

    def test_bare_forms_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x3A, 0x21, 0xC1, 0]), 0x1000)
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x3A, 0x17, 0xC8, 0]), 0x1000)

if __name__ == "__main__":
    unittest.main()
