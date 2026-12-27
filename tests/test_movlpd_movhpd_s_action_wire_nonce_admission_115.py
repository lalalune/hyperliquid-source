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

class MovlpdMovhpdTests(unittest.TestCase):
    def _machine(self):
        machine = make_mem()
        machine.regs[0] = target.STACK_TOP - 16
        machine.memory.write(target.STACK_TOP - 16, 8, 0x1122334455667788)
        machine.xmm[1] = pack([0xAAAAAAAA, 0xBBBBBBBB,
                               0xCCCCCCCC, 0xDDDDDDDD], 4)
        return machine

    def test_movlpd_merges_low(self):
        machine = self._machine()
        row = target.decode(window([0x66, 0x0F, 0x12, 0x08]), 0x1000)
        self.assertEqual(row.op, "movlpd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0x55667788, 0x11223344,
                          0xCCCCCCCC, 0xDDDDDDDD])

    def test_movhpd_merges_high(self):
        machine = self._machine()
        machine.step(target.decode(
            window([0x66, 0x0F, 0x16, 0x08]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xAAAAAAAA, 0xBBBBBBBB,
                          0x55667788, 0x11223344])

    def test_register_operand_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x66, 0x0F, 0x12, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
