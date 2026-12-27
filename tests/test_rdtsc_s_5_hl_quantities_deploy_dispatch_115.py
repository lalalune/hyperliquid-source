import math, pathlib, struct, sys, unittest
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

class RdtscTests(unittest.TestCase):
    def test_counter_reads(self):
        machine = make()
        machine.tsc = 0x1122334455667788
        machine.tsc_aux = 0x2A
        machine.pmc = {1: 0xAABBCCDD}
        row = target.decode(window([0x0F, 0x31]), 0x1000)
        self.assertEqual(row.op, "rdtsc")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0x55667788)
        self.assertEqual(machine.regs[2], 0x11223344)
        row = target.decode(window([0x0F, 0x01, 0xF9]), 0x1000)
        self.assertEqual(row.op, "rdtscp")
        machine.step(row)
        self.assertEqual(machine.regs[1], 0x2A)
        machine.regs[1] = 1
        row = target.decode(window([0x0F, 0x33]), 0x1000)
        self.assertEqual(row.op, "rdpmc")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0xAABBCCDD)
        self.assertEqual(machine.regs[2], 0)
        machine.regs[0] = 6
        row = target.decode(window([0x0F, 0x37]), 0x1000)
        self.assertEqual(row.op, "getsec")
        machine.step(row)
        self.assertEqual(machine.getsec_ops, [6])

if __name__ == "__main__":
    unittest.main()
