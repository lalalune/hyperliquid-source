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
            for shift in range(0, 8 * 32, 8 * size)]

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

class BmiTests(unittest.TestCase):
    def test_andn_and_bextr(self):
        machine = make()
        machine.regs[3] = 0xFF00FF00
        machine.regs[1] = 0x0F0F0F0F
        row = target.decode(window([0xC4, 0xE2, 0x60, 0xF2, 0xC1]), 0x1000)
        self.assertEqual(row.op, "andn")
        machine.step(row)
        self.assertEqual(machine.regs[0], 0x000F000F)
        machine.regs[3] = 0xDEADBEEF
        machine.regs[1] = 0x0808
        machine.step(target.decode(window([0xC4, 0xE2, 0x70, 0xF7, 0xC3]), 0x1000))
        self.assertEqual(machine.regs[0], 0xBE)
    def test_blsi_blsmsk_blsr(self):
        machine = make()
        machine.regs[3] = 0x50
        machine.step(target.decode(window([0xC4, 0xE2, 0x78, 0xF3, 0xDB]), 0x1000))
        self.assertEqual((machine.regs[0], machine.cf), (0x10, True))
        machine.step(target.decode(window([0xC4, 0xE2, 0x78, 0xF3, 0xD3]), 0x1000))
        self.assertEqual((machine.regs[0], machine.cf), (0x5F, False))
        machine.step(target.decode(window([0xC4, 0xE2, 0x78, 0xF3, 0xCB]), 0x1000))
        self.assertEqual((machine.regs[0], machine.cf), (0x40, False))
    def test_bzhi_pdep_pext_and_64bit_andn(self):
        machine = make()
        machine.regs[3] = 0xFFFFFFFF
        machine.regs[1] = 12
        machine.step(target.decode(window([0xC4, 0xE2, 0x70, 0xF5, 0xC3]), 0x1000))
        self.assertEqual((machine.regs[0], machine.cf), (0xFFF, False))
        machine.regs[3] = 0b1011
        machine.regs[1] = 0b11010101
        machine.step(target.decode(window([0xC4, 0xE2, 0x63, 0xF5, 0xC1]), 0x1000))
        self.assertEqual(machine.regs[0], 0b1000101)
        machine.regs[3] = 0b1011
        machine.regs[1] = 0b1011
        machine.step(target.decode(window([0xC4, 0xE2, 0x62, 0xF5, 0xC1]), 0x1000))
        self.assertEqual(machine.regs[0], 0b111)
        machine.regs[3] = 0
        machine.regs[1] = (1 << 64) - 1
        machine.step(target.decode(window([0xC4, 0xE2, 0xE0, 0xF2, 0xC1]), 0x1000))
        self.assertEqual(machine.regs[0], (1 << 64) - 1)

if __name__ == "__main__":
    unittest.main()
