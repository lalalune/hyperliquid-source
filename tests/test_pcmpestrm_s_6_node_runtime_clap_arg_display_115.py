import math, pathlib, struct, sys, unittest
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
    machine.ymm = [0] * 16
    machine.mxcsr = 0x1F80
    machine.k = [0] * 8
    machine.pkru = 0
    machine.memory = Mem()
    return machine

def lanes(value, size):
    return [(value >> shift) & ((1 << (8 * size)) - 1)
            for shift in range(0, 128, 8 * size)]

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

def f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]

def f64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]

class Mem:
    def __init__(self, store=None):
        self.store = dict(store) if store else dict()
    def write(self, addr, count, value):
        self.store[addr] = value & ((1 << (8 * count)) - 1)
    def read(self, addr, count):
        return self.store.get(addr, 0) & ((1 << (8 * count)) - 1)
    def bytes_at(self, addr, count):
        return self.read(addr, count).to_bytes(count, "little")

class PcmpestrmTests(unittest.TestCase):
    def test_string_compare(self):
        machine = make()
        machine.xmm[0] = pack([1, 2, 3, 4] + [0] * 12, 1)
        machine.xmm[1] = pack([1, 9, 3, 9] + [0] * 12, 1)
        machine.regs[0] = 4
        machine.regs[2] = 4
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x60, 0xC1, 0x02]), 0x1000)
        self.assertEqual(row.op, "pcmpestrm")
        machine.step(row)
        self.assertEqual(machine.xmm[0], 0b0101)
        machine.xmm[0] = pack([1, 2, 3, 4] + [0] * 12, 1)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x61, 0xC1, 0x02]), 0x1000)
        self.assertEqual(row.op, "pcmpestri")
        machine.step(row)
        self.assertEqual(machine.regs[1], 0)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.zf)
        machine.xmm[0] = pack([1, 2, 0] + [0] * 13, 1)
        machine.xmm[1] = pack([1, 9, 0] + [0] * 13, 1)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x63, 0xC1, 0x02]), 0x1000)
        self.assertEqual(row.op, "pcmpistri")
        machine.step(row)
        self.assertEqual(machine.regs[1], 0)
        self.assertTrue(machine.cf)
        machine.xmm[0] = pack([1, 2, 0] + [0] * 13, 1)
        row = target.decode(
            window([0x66, 0x0F, 0x3A, 0x62, 0xC1, 0x42]), 0x1000)
        self.assertEqual(row.op, "pcmpistrm")
        machine.step(row)
        self.assertEqual(machine.xmm[0] & 0xFF, 0xFF)
        self.assertEqual((machine.xmm[0] >> 8) & 0xFF, 0)

if __name__ == "__main__":
    unittest.main()
