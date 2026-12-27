import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target  # noqa: E402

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

class MovdupTests(unittest.TestCase):
    def test_movddup_duplicates_low_qword(self):
        machine = make()
        machine.xmm[2] = pack([5, 9], 8)
        row = target.decode(window([0xF2, 0x0F, 0x12, 0xCA]), 0x1000)
        self.assertEqual(row.op, "movddup")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [5, 5])

    def test_movsldup_duplicates_even_dwords(self):
        machine = make()
        machine.xmm[2] = pack([1, 2, 3, 4], 4)
        row = target.decode(window([0xF3, 0x0F, 0x12, 0xCA]), 0x1000)
        self.assertEqual(row.op, "movsldup")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [1, 1, 3, 3])

if __name__ == "__main__":
    unittest.main()
