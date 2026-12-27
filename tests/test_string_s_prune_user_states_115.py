import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import prune_user_states_115 as target  # noqa: E402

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

class StringOpsTests(unittest.TestCase):
    def test_decode_forms(self):
        row = target.decode(window([0xA4]), 0x1000)
        self.assertEqual((row.op, row.width, row.cc), ("movs", 1, 0))
        row = target.decode(window([0xF3, 0x48, 0xA5]), 0x1000)
        self.assertEqual((row.op, row.width, row.cc), ("movs", 8, 1))
        self.assertEqual(target.decode(window([0xFC]), 0x1000).op, "cld")
        self.assertEqual(target.decode(window([0xFD]), 0x1000).op, "std")
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0xF2, 0xA4]), 0x1000)

    def test_rep_movsb_and_zero_count(self):
        machine = make_mem()
        machine.memory.write(target.HEAP_BASE, 4, 0x44332211)
        machine.regs[target.RSI] = target.HEAP_BASE
        machine.regs[target.RDI] = target.HEAP_BASE + 0x100
        machine.regs[target.RCX] = 4
        machine.step(target.decode(window([0xF3, 0xA4]), 0x1000))
        self.assertEqual(machine.memory.read(target.HEAP_BASE + 0x100, 4), 0x44332211)
        self.assertEqual(machine.regs[target.RCX], 0)
        self.assertEqual(machine.regs[target.RSI], target.HEAP_BASE + 4)
        self.assertEqual(machine.regs[target.RDI], target.HEAP_BASE + 0x104)
        machine.regs[target.RSI] = machine.regs[target.RDI] = 0
        machine.step(target.decode(window([0xF3, 0xA4]), 0x1000))
        self.assertEqual((machine.regs[target.RSI], machine.regs[target.RDI]), (0, 0))

    def test_std_movsb_backward(self):
        machine = make_mem()
        machine.memory.write(target.HEAP_BASE, 4, 0x44332211)
        machine.step(target.decode(window([0xFD]), 0x1000))
        machine.regs[target.RSI] = target.HEAP_BASE + 3
        machine.regs[target.RDI] = target.HEAP_BASE + 0x103
        machine.regs[target.RCX] = 4
        machine.step(target.decode(window([0xF3, 0xA4]), 0x1000))
        self.assertEqual(machine.memory.read(target.HEAP_BASE + 0x100, 4), 0x44332211)
        machine.step(target.decode(window([0xFC]), 0x1000))
        self.assertFalse(machine.df)

    def test_repe_cmpsb_stops_on_mismatch(self):
        machine = make_mem()
        machine.memory.write(target.HEAP_BASE, 3, 0x332211)
        machine.memory.write(target.HEAP_BASE + 0x100, 3, 0x339911)
        machine.regs[target.RSI] = target.HEAP_BASE
        machine.regs[target.RDI] = target.HEAP_BASE + 0x100
        machine.regs[target.RCX] = 3
        machine.step(target.decode(window([0xF3, 0xA6]), 0x1000))
        self.assertFalse(machine.zf)
        self.assertEqual(machine.regs[target.RCX], 1)
        self.assertEqual(machine.regs[target.RSI], target.HEAP_BASE + 2)

    def test_repne_scasb_and_stosq_lodsb(self):
        machine = make_mem()
        machine.memory.write(target.HEAP_BASE, 3, 0x332211)
        machine.regs[target.RAX] = 0x33
        machine.regs[target.RDI] = target.HEAP_BASE
        machine.regs[target.RCX] = 3
        machine.step(target.decode(window([0xF2, 0xAE]), 0x1000))
        self.assertTrue(machine.zf)
        self.assertEqual(machine.regs[target.RCX], 0)
        machine.regs[target.RAX] = 0x1122334455667788
        machine.regs[target.RDI] = target.HEAP_BASE + 0x200
        machine.step(target.decode(window([0x48, 0xAB]), 0x1000))
        self.assertEqual(machine.memory.read(target.HEAP_BASE + 0x200, 8),
                         0x1122334455667788)
        machine.regs[target.RSI] = target.HEAP_BASE + 0x200
        machine.regs[target.RAX] = 0
        machine.step(target.decode(window([0xAC]), 0x1000))
        self.assertEqual(machine.regs[target.RAX], 0x88)

if __name__ == "__main__":
    unittest.main()
