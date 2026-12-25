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
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
    return machine

class Cmpxchg8bTests(unittest.TestCase):
    def test_decode_and_match(self):
        row = target.decode(window([0x0F, 0xC7, 0x0B]), 0x1000)
        self.assertEqual((row.op, row.width), ("cmpxchg8b", 8))
        machine = make_mem()
        machine.regs[target.RBX] = target.HEAP_BASE
        machine.memory.write(target.HEAP_BASE, 8, 0x2222222211111111)
        machine.regs[target.RDX] = 0x22222222
        machine.regs[target.RAX] = 0x11111111
        machine.regs[target.RCX] = 0x44444444
        # RBX is the address here, so use a second register pair check below.
        machine.step(target.Insn(0x1000, 3, "cmpxchg8b",
                                 ("m", target.RBX, None, 1, 0, False), width=8))
        self.assertTrue(machine.zf)
    def test_mismatch_loads_accumulator_pair(self):
        machine = make_mem()
        machine.regs[target.RBX] = target.HEAP_BASE
        machine.memory.write(target.HEAP_BASE, 8, 0x2222222211111111)
        machine.regs[target.RDX] = 0
        machine.regs[target.RAX] = 0
        machine.step(target.decode(window([0x0F, 0xC7, 0x0B]), 0x1000))
        self.assertFalse(machine.zf)
        self.assertEqual((machine.regs[target.RDX], machine.regs[target.RAX]),
                         (0x22222222, 0x11111111))
    def test_register_operand_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0xC7, 0xCB]), 0x1000)
if __name__ == "__main__":
    unittest.main()
