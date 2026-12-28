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

class Cvtps2piTests(unittest.TestCase):
    def test_convert_to_packed_integers(self):
        machine = make()
        machine.xmm[1] = pack([f32(1.5), f32(2.5)], 4)
        machine.xmm[0] = 0x5555 << 64
        row = target.decode(window([0x0F, 0x2D, 0xC1]), 0x1000)
        self.assertEqual(row.op, "cvtps2pi")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 4)[:2], [2, 2])
        self.assertEqual(machine.xmm[0] >> 64, 0x5555)
        machine.xmm[1] = pack([f32(-1.9), f32(3.9)], 4)
        row = target.decode(window([0x0F, 0x2C, 0xC1]), 0x1000)
        self.assertEqual(row.op, "cvttps2pi")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 4)[:2],
                         [(-1) & 0xFFFFFFFF, 3])
        machine.xmm[1] = pack([f64(4.5), f64(1e30)], 8)
        row = target.decode(window([0x66, 0x0F, 0x2D, 0xC1]), 0x1000)
        self.assertEqual(row.op, "cvtpd2pi")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[0], 4)[:2], [4, 0x80000000])
        row = target.decode(window([0x66, 0x0F, 0x2C, 0xC1]), 0x1000)
        self.assertEqual(row.op, "cvttpd2pi")

if __name__ == "__main__":
    unittest.main()
