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

class LdmxcsrTests(unittest.TestCase):
    def test_ldmxcsr_stmxcsr_roundtrip(self):
        machine = make_mem()
        addr = target.STACK_TOP - 16
        machine.regs[0] = addr
        machine.memory.write(addr, 4, 0x7F80)
        row = target.decode(window([0x0F, 0xAE, 0x10]), 0x1000)
        self.assertEqual(row.op, "ldmxcsr")
        machine.step(row)
        self.assertEqual(machine.mxcsr, 0x7F80)
        machine.memory.write(addr, 4, 0)
        row = target.decode(window([0x0F, 0xAE, 0x18]), 0x1000)
        self.assertEqual(row.op, "stmxcsr")
        machine.step(row)
        self.assertEqual(machine.memory.read(addr, 4), 0x7F80)

    def test_stmxcsr_default_and_clflush(self):
        machine = make_mem()
        addr = target.STACK_TOP - 16
        machine.regs[0] = addr
        machine.step(target.decode(window([0x0F, 0xAE, 0x18]), 0x1000))
        self.assertEqual(machine.memory.read(addr, 4), 0x1F80)
        row = target.decode(window([0x0F, 0xAE, 0x38]), 0x1000)
        self.assertEqual(row.op, "clflush")
        machine.step(row)

if __name__ == "__main__":
    unittest.main()
