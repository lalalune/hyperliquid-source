import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_blake2f_compress115 as target  # noqa: E402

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

class PextrbTests(unittest.TestCase):
    def test_pextrb_to_register(self):
        machine = make()
        machine.xmm[2] = pack([0x11223344, 0x55667788, 0, 0], 4)
        machine.regs[1] = 0xFFFFFFFFFFFFFFFF
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x14, 0xCA, 0x05]), 0x1000)
        self.assertEqual(row.op, "pextrb")
        machine.step(row)
        self.assertEqual(machine.regs[1], 0x77)

    def test_pextrd_to_register(self):
        machine = make()
        machine.xmm[2] = pack([10, 20, 30, 40], 4)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x16, 0xCA, 0x02]), 0x1000)
        self.assertEqual(row.op, "pextrd")
        machine.step(row)
        self.assertEqual(machine.regs[1], 30)

    def test_pinsrb_from_register(self):
        machine = make()
        machine.xmm[1] = pack([0x11223344, 0, 0, 0], 4)
        machine.regs[2] = 0xAB
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x20, 0xCA, 0x01]), 0x1000)
        self.assertEqual(row.op, "pinsrb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0x1122AB44, 0, 0, 0])

    def test_pinsrd_from_register(self):
        machine = make()
        machine.xmm[1] = pack([10, 20, 30, 40], 4)
        machine.regs[2] = 99
        machine.step(target.decode(
            window([0x66, 0x0F, 0x3A, 0x22, 0xCA, 0x03]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [10, 20, 30, 99])

if __name__ == "__main__":
    unittest.main()
