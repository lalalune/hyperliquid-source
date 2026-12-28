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

class VblendvpdTests(unittest.TestCase):
    def test_ymm_blend(self):
        machine = make()
        machine.ymm[1] = 25108406941546723056364004793593481054836439088298861789185
        machine.xmm[1] = machine.ymm[1] & ((1 << 128) - 1)
        machine.ymm[2] = 420565816270907611199456527571695588468639577234378135175232
        machine.xmm[2] = machine.ymm[2] & ((1 << 128) - 1)
        machine.ymm[3] = 57896044618658097711785492504343953926805133516280751251460479307672448925696
        machine.xmm[3] = machine.ymm[3] & ((1 << 128) - 1)
        row = target.decode(window([196, 227, 117, 75, 194, 48]), 0x1000)
        self.assertEqual(row.op, "vblendvpd")
        machine.step(row)
        self.assertEqual(machine.ymm[0], 420565816270907611178018738455676465270446976966176737853441)

if __name__ == "__main__":
    unittest.main()
