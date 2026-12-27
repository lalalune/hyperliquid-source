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

class ValignTests(unittest.TestCase):
    def test_valignd_shift_and_imm_masking(self):
        machine = make()
        machine.xmm[2] = pack([10, 11, 12, 13], 4)
        machine.xmm[3] = pack([20, 21, 22, 23], 4)
        row = target.decode(window(evex(3, 0, 2, 0x03, 0xCB, 1)), 0x1000)
        self.assertEqual(row.op, "valignd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [21, 22, 23, 10])
        machine.step(target.decode(window(evex(3, 0, 2, 0x03, 0xCB, 6)), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [22, 23, 10, 11])
        machine.step(target.decode(window(evex(3, 0, 2, 0x03, 0xCB, 0)), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [20, 21, 22, 23])
    def test_valignq_masked_and_broadcast(self):
        machine = make()
        machine.xmm[1] = pack([0xAAAA, 0xBBBB], 8)
        machine.xmm[2] = pack([10, 11], 8)
        machine.xmm[3] = pack([20, 21], 8)
        machine.kregs[1] = 0b10
        row = target.decode(window(evex(3, 1, 2, 0x03, 0xCB, 1, aaa=1)), 0x1000)
        self.assertEqual(row.op, "valignq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [0xAAAA, 10])
        machine.memory = Mem({0x3000: 0x1122334455667788})
        machine.regs[0] = 0x3000
        machine.step(target.decode(window(evex(3, 1, 2, 0x03, 0x08, 0, b=1)), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 8),
                         [0x1122334455667788, 0x1122334455667788])

if __name__ == "__main__":
    unittest.main()
