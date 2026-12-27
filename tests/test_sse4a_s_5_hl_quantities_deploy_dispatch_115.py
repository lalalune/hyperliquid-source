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

class Sse4aTests(unittest.TestCase):
    def test_extrq_immediate(self):
        machine = make()
        machine.xmm[1] = 0x112233445566778899AABBCCDDEEFF00
        row = target.decode(window([0x66, 0x0F, 0x78, 0xC1, 0x08, 0x04]), 0x1000)
        self.assertEqual(row.op, "extrq")
        machine.step(row)
        self.assertEqual(machine.xmm[1], 0xF0)
    def test_extrq_register_control(self):
        machine = make()
        machine.xmm[1] = 0xFF00
        machine.xmm[2] = (8 << 8) | 8
        row = target.decode(window([0x66, 0x0F, 0x79, 0xCA]), 0x1000)
        self.assertEqual(row.op, "extrq")
        machine.step(row)
        self.assertEqual(machine.xmm[1], 0xFF)
    def test_insertq_immediate_keeps_upper(self):
        machine = make()
        machine.xmm[1] = 0x11223344556677880000000000000000
        machine.xmm[2] = 0xAB
        row = target.decode(window([0xF2, 0x0F, 0x78, 0xCA, 0x08, 0x04]), 0x1000)
        self.assertEqual(row.op, "insertq")
        machine.step(row)
        self.assertEqual(machine.xmm[1],
                         0x11223344556677880000000000000AB0)

if __name__ == "__main__":
    unittest.main()
