import math, pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "tools"))

import vaults_transfer_wrappers_115 as target  # noqa: E402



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



class MaskmovdquTests(unittest.TestCase):
    def test_decode_execute(self):
        machine = make()
        machine.xmm[1] = 0x7F807F01FF00806401017F02FF7F0102
        machine.xmm[2] = 0x8080017FFF00806401017F02FF7F0102
        machine.regs[7] = 0x2000
        row = target.decode(window([0x66, 0x0F, 0xF7, 0xCA]), 0x1000)
        self.assertEqual(row.op, "maskmovdqu")
        self.assertEqual(row.size, 4)
        machine.step(row)
        self.assertEqual(machine.memory.store[0x2003], 0xFF)
        self.assertEqual(machine.memory.store[0x2009], 0x80)
        self.assertEqual(machine.memory.store[0x200B], 0xFF)
        self.assertEqual(machine.memory.store[0x200E], 0x80)
        self.assertEqual(machine.memory.store[0x200F], 0x7F)
        self.assertNotIn(0x2000, machine.memory.store)
        self.assertNotIn(0x2001, machine.memory.store)
        self.assertNotIn(0x2002, machine.memory.store)
        self.assertNotIn(0x2004, machine.memory.store)
        self.assertNotIn(0x2005, machine.memory.store)
        self.assertNotIn(0x2006, machine.memory.store)
        self.assertNotIn(0x2007, machine.memory.store)
        self.assertNotIn(0x2008, machine.memory.store)
        self.assertNotIn(0x200A, machine.memory.store)
        self.assertNotIn(0x200C, machine.memory.store)
        self.assertNotIn(0x200D, machine.memory.store)

if __name__ == "__main__":
    unittest.main()
