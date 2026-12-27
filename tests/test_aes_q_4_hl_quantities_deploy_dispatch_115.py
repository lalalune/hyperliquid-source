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

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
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

class AesTests(unittest.TestCase):
    def test_zero_state_rounds(self):
        machine = make()
        machine.xmm[1] = 0
        machine.xmm[2] = 0
        row = target.decode(window([0x66, 0x0F, 0x38, 0xDC, 0xCA]), 0x1000)
        self.assertEqual(row.op, "aesenc")
        machine.step(row)
        self.assertEqual(machine.xmm[1], int.from_bytes(bytes([0x63] * 16), "little"))
        machine.xmm[1] = 0
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0xDD, 0xCA]), 0x1000))
        self.assertEqual(machine.xmm[1], int.from_bytes(bytes([0x63] * 16), "little"))
        machine.xmm[1] = 0x63 * ((1 << 128) - 1) // 0xFF
        machine.step(target.decode(window([0x66, 0x0F, 0x38, 0xDF, 0xCA]), 0x1000))
        self.assertEqual(machine.xmm[1], 0)
    def test_keygenassist_rcon(self):
        machine = make()
        machine.xmm[2] = 0
        machine.step(target.decode(window([0x66, 0x0F, 0x3A, 0xDF, 0xCA, 0x01]), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4)[1], 0x63636362)

if __name__ == "__main__":
    unittest.main()
