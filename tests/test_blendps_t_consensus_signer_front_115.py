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

class BlendpsTests(unittest.TestCase):
    def test_blendps_dwords(self):
        machine = make()
        machine.xmm[1] = pack([10, 20, 30, 40], 4)
        machine.xmm[2] = pack([1, 2, 3, 4], 4)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x0C, 0xCA, 0x05]), 0x1000)
        self.assertEqual(row.op, "blendps")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [1, 20, 3, 40])

    def test_blendpd_qwords(self):
        machine = make()
        machine.xmm[1] = pack([10, 20], 8)
        machine.xmm[2] = pack([1, 2], 8)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x0D, 0xCA, 0x02]), 0x1000)
        self.assertEqual(row.op, "blendpd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [10, 2])

    def test_pblendw_words(self):
        machine = make()
        machine.xmm[1] = pack([10, 20, 30, 40, 50, 60, 70, 80], 2)
        machine.xmm[2] = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x0E, 0xCA, 0x81]), 0x1000)
        self.assertEqual(row.op, "pblendw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [1, 20, 30, 40, 50, 60, 70, 8])

if __name__ == "__main__":
    unittest.main()
