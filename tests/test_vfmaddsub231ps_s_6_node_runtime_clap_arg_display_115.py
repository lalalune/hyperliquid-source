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



class Vfmaddsub231psTests(unittest.TestCase):
    def test_ymm(self):
        machine = make()
        machine.ymm[0] = 28948022316069035524249681635050776335449147511922306584203220160560005906432
        machine.xmm[0] = machine.ymm[0] & ((1 << 128) - 1)
        machine.ymm[1] = 29061100528241180194266281953937693430509495744390753094297763989312193429504
        machine.xmm[1] = machine.ymm[1] & ((1 << 128) - 1)
        machine.ymm[2] = 29174178740413324864282882272824610525569843976859199604392307818064380952576
        machine.xmm[2] = machine.ymm[2] & ((1 << 128) - 1)
        row = target.decode(window([196, 226, 117, 182, 194]), 0x1000)
        self.assertEqual(row.op, "vfmaddsub231ps")
        machine.step(row)
        self.assertEqual(machine.ymm[0], 29569952482989503136423844092252913603667439222537902958651169109479891402752)
        self.assertEqual(machine.xmm[0], 29569952482989503136423844092252913603667439222537902958651169109479891402752 & ((1 << 128) - 1))

if __name__ == "__main__":
    unittest.main()
