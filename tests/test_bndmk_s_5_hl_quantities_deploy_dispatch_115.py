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

class BndmkTests(unittest.TestCase):
    def test_mpx_family_recorded(self):
        machine = make()
        machine.regs[3] = 0x2000
        machine.memory.write(0x2000, 16, 0xABCD)
        cases = [([0xF3, 0x0F, 0x1B, 0x03], "bndmk"),
                 ([0xF3, 0x0F, 0x1A, 0xC3], "bndcl"),
                 ([0xF2, 0x0F, 0x1A, 0xC3], "bndcu"),
                 ([0xF2, 0x0F, 0x1B, 0xC3], "bndcn"),
                 ([0x66, 0x0F, 0x1A, 0xC1], "bndmov"),
                 ([0x0F, 0x1A, 0x04, 0x03], "bndldx"),
                 ([0x0F, 0x1B, 0x04, 0x03], "bndstx")]
        for raw, name in cases:
            row = target.decode(window(raw), 0x1000)
            self.assertEqual(row.op, name)
            machine.step(row)
        self.assertEqual([entry[0] for entry in machine.mpx_ops],
                         [name for _raw, name in cases])
        self.assertEqual(machine.mpx_ops[0], ("bndmk", 0, 0x2000))
        self.assertEqual(machine.bnd[0], 0xABCD)
        self.assertEqual(machine.memory.read(0x2000, 16), 0xABCD)

if __name__ == "__main__":
    unittest.main()
