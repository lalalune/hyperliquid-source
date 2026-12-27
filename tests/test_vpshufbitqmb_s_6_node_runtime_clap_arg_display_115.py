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
    machine.kregs = [0] * 8
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.df = False
    return machine

def lanes(value, size):
    return [(value >> shift) & ((1 << (8 * size)) - 1)
            for shift in range(0, 128, 8 * size)]

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

def evex(map_, w, vvvv, opcode, modrm, imm=None, aaa=0, z=0, b=0):
    raw = [0x62, 0xF0 | map_, (w << 7) | ((~vvvv & 15) << 3) | 0x05,
           (z << 7) | (b << 4) | 0x08 | aaa, opcode, modrm]
    if imm is not None:
        raw.append(imm)
    return raw

class Mem:
    def __init__(self, store=None):
        self.store = dict(store) if store else dict()
    def write(self, addr, count, value):
        self.store[addr] = value & ((1 << (8 * count)) - 1)
    def read(self, addr, count):
        return self.store.get(addr, 0) & ((1 << (8 * count)) - 1)
    def bytes_at(self, addr, count):
        return self.read(addr, count).to_bytes(count, "little")

class VpshufbitqmbTests(unittest.TestCase):
    def setup_data(self, machine):
        machine.xmm[2] = ((1 << 0) | (1 << 5) | (1 << 63)
                          | ((1 << 1) | (1 << 62)) << 64)
        return [0, 5, 63, 1, 69, 255, 2, 6,
                1, 62, 0, 65, 63, 190, 3, 61]
    def test_bit_shuffle_into_mask(self):
        machine = make()
        machine.xmm[3] = pack(self.setup_data(machine), 1)
        row = target.decode(window(evex(2, 0, 2, 0x8F, 0xCB)), 0x1000)
        self.assertEqual(row.op, "vpshufbitqmb")
        machine.step(row)
        # Low lane bits 0,1,2,4,5; high lane bits 8,9,11,13.
        self.assertEqual(machine.kregs[1], 0x2B37)
    def test_memory_indexes_and_writemask_merge(self):
        machine = make()
        indexes = self.setup_data(machine)
        machine.memory = Mem({0x3000: pack(indexes, 1)})
        machine.regs[0] = 0x3000
        machine.kregs[1] = 0xFF00
        machine.kregs[2] = 0x00FF
        machine.step(target.decode(
            window(evex(2, 0, 2, 0x8F, 0x08, aaa=2)), 0x1000))
        self.assertEqual(machine.kregs[1], 0xFF37)
    def test_all_zero_and_all_one_data(self):
        machine = make()
        machine.xmm[2] = 0
        machine.xmm[3] = pack(list(range(16)), 1)
        machine.kregs[1] = 0xFFFF
        machine.step(target.decode(window(evex(2, 0, 2, 0x8F, 0xCB)), 0x1000))
        self.assertEqual(machine.kregs[1], 0)
        machine.xmm[2] = (1 << 128) - 1
        machine.step(target.decode(window(evex(2, 0, 2, 0x8F, 0xCB)), 0x1000))
        self.assertEqual(machine.kregs[1], 0xFFFF)

if __name__ == "__main__":
    unittest.main()
