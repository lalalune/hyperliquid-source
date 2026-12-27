import math, pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as target  # noqa: E402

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

class Cmpxchg8bTests(unittest.TestCase):
    def test_exchange_and_mismatch(self):
        machine = make_mem()
        machine.regs[target.RAX] = target.STACK_TOP - 16
        machine.memory.write(target.STACK_TOP - 16, 8, 0x1122334455667788)
        machine.regs[target.RAX] = 0x55667788
        machine.regs[target.RDX] = 0x11223344
        machine.regs[target.RBX] = 0xAABBCCDD
        machine.regs[target.RCX] = 0x99
        machine.regs[0] = machine.regs[target.RAX]
        addr = target.STACK_TOP - 16
        machine.regs[6] = addr
        row = target.decode(window([0x0F, 0xC7, 0x0E]), 0x1000)
        self.assertEqual(row.op, "cmpxchg8b")
        machine.step(row)
        self.assertTrue(machine.zf)
        self.assertEqual(machine.memory.read(addr, 8), 0x00000099AABBCCDD)
        machine.step(row)
        self.assertFalse(machine.zf)
        self.assertEqual(machine.regs[target.RAX], 0xAABBCCDD)

if __name__ == "__main__":
    unittest.main()
