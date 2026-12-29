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

class Vgatherpf0dpsTests(unittest.TestCase):
    def test_prefetch_family_recorded(self):
        machine = make()
        cases = [
            ([0x62, 0xF2, 0x7D, 0x49, 0xC6, 0x0C, 0x0D, 0, 0, 0, 0],
             "vgatherpf0dps"),
            ([0x62, 0xF2, 0x7D, 0x49, 0xC6, 0x14, 0x0D, 0, 0, 0, 0],
             "vgatherpf1dps"),
            ([0x62, 0xF2, 0x7D, 0x49, 0xC6, 0x2C, 0x0D, 0, 0, 0, 0],
             "vscatterpf0dps"),
            ([0x62, 0xF2, 0x7D, 0x49, 0xC7, 0x0C, 0x0D, 0, 0, 0, 0],
             "vgatherpf0qps"),
        ]
        for raw, name in cases:
            row = target.decode(window(raw), 0x1000)
            self.assertEqual(row.op, name)
            self.assertEqual(row.size, 11)
            machine.step(row)
        self.assertEqual(machine.prefetch_ops,
                         [("vgatherpf0dps", 1, 1), ("vgatherpf1dps", 1, 1),
                          ("vscatterpf0dps", 1, 1), ("vgatherpf0qps", 1, 1)])

if __name__ == "__main__":
    unittest.main()
