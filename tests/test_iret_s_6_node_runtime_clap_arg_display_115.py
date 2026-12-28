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
    machine.af = False
    machine.interrupt_flag = False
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

class IretTests(unittest.TestCase):
    def test_iretq_pops_frame(self):
        machine = make()
        machine.regs[4] = 0x2000
        for index, value in enumerate([0x401000, 0x33, (1 << 9) | (1 << 6),
                                       0x7FF000, 0x2B]):
            machine.memory.write(0x2000 + 8 * index, 8, value)
        row = target.decode(window([0x48, 0xCF]), 0x1000)
        self.assertEqual(row.op, "iret")
        self.assertEqual(machine.step(row), 0x401000)
        self.assertEqual(machine.regs[4], 0x7FF000)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.interrupt_flag)
        self.assertFalse(machine.cf)
    def test_iretd_pops_three_slots(self):
        machine = make()
        machine.regs[4] = 0x2000
        for index, value in enumerate([0x401000, 0x23, 1 << 7]):
            machine.memory.write(0x2000 + 4 * index, 4, value)
        row = target.decode(window([0xCF]), 0x1000)
        self.assertEqual(machine.step(row), 0x401000)
        self.assertEqual(machine.regs[4], 0x2000 + 12)
        self.assertTrue(machine.sf)

if __name__ == "__main__":
    unittest.main()
