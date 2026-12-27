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

class XsavecTests(unittest.TestCase):
    def test_save_then_restore_roundtrip(self):
        machine = make()
        store = {}
        class ByteMem:
            def write(self, addr, count, value):
                for i in range(count):
                    store[addr + i] = (value >> (8 * i)) & 0xFF
            def read(self, addr, count):
                return sum(store.get(addr + i, 0) << (8 * i) for i in range(count))
            def bytes_at(self, addr, count):
                return bytes(store.get(addr + i, 0) for i in range(count))
        machine.memory = ByteMem()
        machine.regs[0] = 0x4000
        machine.xmm[3] = 0x0123456789ABCDEF
        machine.mxcsr = 0x9F80
        row = target.decode(window([0x0F, 0xC7, 0x20]), 0x1000)
        self.assertEqual(row.op, "xsavec")
        machine.step(row)
        machine.xmm[3] = 0
        machine.mxcsr = 0x1F80
        machine.step(target.decode(window([0x0F, 0xC7, 0x18]), 0x1000))
        self.assertEqual(machine.xmm[3], 0x0123456789ABCDEF)
        self.assertEqual(machine.mxcsr, 0x9F80)

if __name__ == "__main__":
    unittest.main()
