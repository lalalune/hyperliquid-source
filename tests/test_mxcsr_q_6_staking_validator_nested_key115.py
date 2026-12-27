import math, pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_validator_nested_key115 as target  # noqa: E402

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

class MxcsrTests(unittest.TestCase):
    def test_load_store_roundtrip(self):
        machine = make_mem()
        machine.regs[target.RAX] = target.STACK_TOP - 16
        machine.memory.write(target.STACK_TOP - 16, 4, 0x9FC0)
        row = target.decode(window([0x0F, 0xAE, 0x10]), 0x1000)
        self.assertEqual(row.op, "ldmxcsr")
        machine.step(row)
        machine.step(target.decode(window([0x0F, 0xAE, 0x18]), 0x1000))
        self.assertEqual(machine.memory.read(target.STACK_TOP - 16, 4), 0x9FC0)
    def test_store_default(self):
        machine = make_mem()
        machine.regs[target.RAX] = target.STACK_TOP - 16
        machine.step(target.decode(window([0x0F, 0xAE, 0x18]), 0x1000))
        self.assertEqual(machine.memory.read(target.STACK_TOP - 16, 4), 0x1F80)

if __name__ == "__main__":
    unittest.main()
