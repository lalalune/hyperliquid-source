import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bridge_eth_event_wire_115 as target  # noqa: E402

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

class PopcntTests(unittest.TestCase):
    def test_counts_bits_and_clears_flags(self):
        machine = make()
        machine.regs[2] = 0b101101
        machine.cf = machine.of = machine.sf = machine.pf = True
        row = target.decode(window([0xF3, 0x0F, 0xB8, 0xCA]), 0x1000)
        self.assertEqual(row.op, "popcnt")
        machine.step(row)
        self.assertEqual(machine.regs[1], 4)
        self.assertFalse(machine.zf or machine.cf or machine.of
                         or machine.sf or machine.pf)

    def test_zero_source_sets_zf_and_word_form_keeps_high_bits(self):
        machine = make()
        machine.regs[0] = 0
        machine.step(target.decode(
            window([0xF3, 0x0F, 0xB8, 0xC8]), 0x1000))
        self.assertEqual(machine.regs[1], 0)
        self.assertTrue(machine.zf)
        machine.regs[1] = 0x12345678
        machine.regs[2] = 0x1FF00
        machine.step(target.decode(
            window([0x66, 0xF3, 0x0F, 0xB8, 0xCA]), 0x1000))
        self.assertEqual(machine.regs[1], 0x12340008)

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0xB8, 0xCA]), 0x1000)

if __name__ == "__main__":
    unittest.main()
