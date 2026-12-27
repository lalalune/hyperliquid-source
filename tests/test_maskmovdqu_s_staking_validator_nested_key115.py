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

class MaskmovdquTests(unittest.TestCase):
    def test_masked_bytes_stored_at_rdi(self):
        machine = make_mem()
        machine.regs[target.RDI] = target.HEAP_BASE
        machine.memory.put_bytes(target.HEAP_BASE, bytes([0xEE] * 16))
        machine.xmm[1] = pack(list(range(16)), 1)
        machine.xmm[2] = pack([0x80, 0x7F] + [0xFF] * 13 + [0x00], 1)
        row = target.decode(window([0x66, 0x0F, 0xF7, 0xCA]), 0x1000)
        self.assertEqual(row.op, "maskmovdqu")
        machine.step(row)
        stored = machine.memory.bytes_at(target.HEAP_BASE, 16)
        self.assertEqual(stored[0], 0)
        self.assertEqual(stored[1], 0xEE)
        self.assertEqual(list(stored[2:15]), list(range(2, 15)))
        self.assertEqual(stored[15], 0xEE)

    def test_memory_operand_and_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x66, 0x0F, 0xF7, 0x08]), 0x1000)
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0xF7, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
