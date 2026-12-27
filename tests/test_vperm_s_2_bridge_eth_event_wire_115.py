import math, pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bridge_eth_event_wire_115 as target  # noqa: E402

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

class VpermTests(unittest.TestCase):
    def test_vpermb_index_masking(self):
        machine = make()
        machine.xmm[2] = pack([15, 0, 16, 255, 3, 2, 1, 0,
                                8, 9, 10, 11, 12, 13, 14, 7], 1)
        machine.xmm[3] = pack(list(range(16)), 1)
        row = target.decode(window(evex(2, 0, 2, 0x8D, 0xCB)), 0x1000)
        self.assertEqual(row.op, "vpermb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1),
                         [15, 0, 0, 15, 3, 2, 1, 0, 8, 9, 10, 11, 12, 13, 14, 7])
    def test_vpermw_and_writemask(self):
        machine = make()
        machine.xmm[1] = pack([0xAAAA] * 8, 2)
        machine.xmm[2] = pack([7, 0, 8, 15, 1, 2, 3, 4], 2)
        machine.xmm[3] = pack([10, 11, 12, 13, 14, 15, 16, 17], 2)
        machine.kregs[2] = 0b00001111
        row = target.decode(window(evex(2, 1, 2, 0x8D, 0xCB, aaa=2, z=1)), 0x1000)
        self.assertEqual(row.op, "vpermw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2),
                         [17, 10, 10, 17, 0, 0, 0, 0])
    def test_memory_source(self):
        machine = make()
        machine.memory = Mem()
        machine.regs[0] = 0x3000
        machine.memory.store[0x3000] = pack(list(range(16)), 1)
        machine.xmm[2] = pack([1] * 16, 1)
        machine.step(target.decode(window(evex(2, 0, 2, 0x8D, 0x08)), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 1), [1] * 16)

if __name__ == "__main__":
    unittest.main()
