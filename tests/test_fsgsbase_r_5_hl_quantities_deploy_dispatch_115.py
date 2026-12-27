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

class FsgsbaseTests(unittest.TestCase):
    def test_wrfsbase_then_rdfsbase(self):
        machine = make()
        machine.regs[1] = 0x12345000
        row = target.decode(window([0xF3, 0x0F, 0xAE, 0xC9]), 0x1000)
        self.assertEqual(row.op, "wrfsbase")
        machine.step(row)
        machine.regs[1] = 0
        machine.step(target.decode(window([0xF3, 0x0F, 0xAE, 0xC1]), 0x1000))
        self.assertEqual(machine.regs[1], 0x12345000)
    def test_rdpid_and_ssp(self):
        machine = make()
        machine.step(target.decode(window([0xF3, 0x0F, 0xC7, 0xF9]), 0x1000))
        self.assertEqual(machine.regs[1], 0)
        machine.regs[1] = 2
        machine.step(target.decode(window([0xF3, 0x0F, 0xAE, 0xE9]), 0x1000))
        machine.step(target.decode(window([0xF3, 0x0F, 0x1E, 0xE9]), 0x1000))
        self.assertEqual(machine.regs[1], 16)

if __name__ == "__main__":
    unittest.main()
