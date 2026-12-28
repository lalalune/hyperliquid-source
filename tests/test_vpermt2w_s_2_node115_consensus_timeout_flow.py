import math, pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "tools"))

import node115_consensus_timeout_flow as target  # noqa: E402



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



class Vpermt2wTests(unittest.TestCase):
    def test_perm2(self):
        machine = make()
        machine.ymm[0] = 5792351062237892280347339033903395421041076382936615479834165393493595783947
        machine.ymm[1] = 17669306414358104249061715283631669928164977250495704834746647372549324805
        machine.xmm[1] = machine.ymm[1] & ((1 << 128) - 1)
        machine.ymm[2] = 5813553550539529487108349971877062238684156261108396768740451973307358774039
        machine.xmm[2] = machine.ymm[2] & ((1 << 128) - 1)
        row = target.decode(window([98, 242, 245, 40, 125, 194]), 0x1000)
        self.assertEqual(row.op, "vpermt2w")
        machine.step(row)
        self.assertEqual(machine.ymm[0], 3415404081212064829834361529637754263606186360124227021581830409918044700492)

if __name__ == "__main__":
    unittest.main()
