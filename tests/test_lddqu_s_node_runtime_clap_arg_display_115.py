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

class LddquTests(unittest.TestCase):
    def test_unaligned_load(self):
        machine = make_mem()
        machine.regs[0] = target.HEAP_BASE + 3
        machine.memory.put_bytes(target.HEAP_BASE + 3, bytes(range(16)))
        row = target.decode(window([0xF2, 0x0F, 0xF0, 0x00]), 0x1000)
        self.assertEqual(row.op, "lddqu")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 1), list(range(16)))

    def test_register_and_bare_forms_refused(self):
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0xF2, 0x0F, 0xF0, 0xC1]), 0x1000)
        with self.assertRaises(target.EvidenceError):
            target.decode(window([0x0F, 0xF0, 0x00]), 0x1000)

if __name__ == "__main__":
    unittest.main()
