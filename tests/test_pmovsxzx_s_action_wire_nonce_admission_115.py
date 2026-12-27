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

class PmovsxzxTests(unittest.TestCase):
    def test_pmovsxbw_sign_extends(self):
        row = target.decode(window([0x66, 0x0F, 0x38, 0x20, 0xC1]), 0x1000)
        self.assertEqual((row.op, row.width, row.cc), ("pmovsx", 16, 0x20))
        machine = make()
        machine.xmm[1] = pack([0x80, 0x7F, 0xFF, 0x01, 0, 0, 0, 0,
                               9, 9, 9, 9, 9, 9, 9, 9], 1)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 2),
                         [0xFF80, 0x007F, 0xFFFF, 0x0001, 0, 0, 0, 0])

    def test_pmovzxbd_and_pmovsxdq(self):
        machine = make()
        machine.xmm[1] = pack([0x80, 0xFF, 0x01, 0x7F], 1)
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x31, 0xC1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 4), [0x80, 0xFF, 0x01, 0x7F])
        machine.xmm[1] = pack([0x80000000, 0x7FFFFFFF], 4)
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x25, 0xC1]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 8),
                         [0xFFFFFFFF80000000, 0x000000007FFFFFFF])

    def test_pmovzxwq_memory_source_reads_four_bytes(self):
        machine = make_mem()
        machine.memory.write(target.HEAP_BASE, 4, 0x80017FFF)
        machine.regs[target.RAX] = target.HEAP_BASE
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0x34, 0x00]), 0x1000))
        self.assertEqual(lanes(machine.xmm[0], 8), [0x7FFF, 0x8001])

    def test_bare_form_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0x38, 0x20, 0xC1]), 0x1000)

if __name__ == "__main__":
    unittest.main()
