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

class MaskAluTests(unittest.TestCase):
    def run_op(self, opcode):
        machine = make()
        machine.kmask = [0] * 8
        machine.kmask[2] = 0xFF00
        machine.kmask[3] = 0x0FF0
        row = target.decode(window([0xC5, 0xEC, opcode, 0xCB]), 0x1000)
        machine.step(row)
        return row.op, machine.kmask[1]
    def test_logic_forms(self):
        self.assertEqual(self.run_op(0x41), ("kandw", 0x0F00))
        self.assertEqual(self.run_op(0x42), ("kandnw", 0x00F0))
        self.assertEqual(self.run_op(0x45), ("korw", 0xFFF0))
        self.assertEqual(self.run_op(0x46), ("kxnorw", 0xF00F))
        self.assertEqual(self.run_op(0x47), ("kxorw", 0xF0F0))
    def test_kaddw_wraps_at_16_bits(self):
        machine = make()
        machine.kmask = [0] * 8
        machine.kmask[2] = 0xFFFF
        machine.kmask[3] = 2
        row = target.decode(window([0xC5, 0xEC, 0x4A, 0xCB]), 0x1000)
        self.assertEqual(row.op, "kaddw")
        machine.step(row)
        self.assertEqual(machine.kmask[1], 1)

if __name__ == "__main__":
    unittest.main()
