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

class VpbroadcastTests(unittest.TestCase):
    def test_broadcastb_from_gpr(self):
        machine = make()
        machine.regs[3] = 0x12345678
        row = target.decode(window(evex(2, 0, 0, 0x7A, 0xCB)), 0x1000)
        self.assertEqual(row.op, "vpbroadcastb")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 1), [0x78] * 16)
    def test_broadcastw_and_q_from_xmm(self):
        machine = make()
        machine.xmm[3] = 0xDEADBEEFCAFEBABE
        row = target.decode(window(evex(2, 0, 0, 0x79, 0xCB)), 0x1000)
        self.assertEqual(row.op, "vpbroadcastw")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 2), [0xBABE] * 8)
        row = target.decode(window(evex(2, 1, 0, 0x59, 0xCB)), 0x1000)
        self.assertEqual(row.op, "vpbroadcastq")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 8), [0xDEADBEEFCAFEBABE] * 2)
    def test_broadcastd_memory_and_writemask(self):
        machine = make()
        machine.memory = Mem({0x3000: 0xDEADBEEF})
        machine.regs[0] = 0x3000
        row = target.decode(window(evex(2, 0, 0, 0x58, 0x08)), 0x1000)
        self.assertEqual(row.op, "vpbroadcastd")
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4), [0xDEADBEEF] * 4)
        machine.xmm[1] = pack([0x11111111, 0x22222222, 0x33333333, 0x44444444], 4)
        machine.xmm[3] = 0xAAAAAAAA
        machine.kregs[1] = 0b0101
        machine.step(target.decode(
            window(evex(2, 0, 0, 0x58, 0xCB, aaa=1, z=1)), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xAAAAAAAA, 0, 0xAAAAAAAA, 0])
        machine.xmm[1] = pack([0x11111111, 0x22222222, 0x33333333, 0x44444444], 4)
        machine.step(target.decode(
            window(evex(2, 0, 0, 0x58, 0xCB, aaa=1)), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xAAAAAAAA, 0x22222222, 0xAAAAAAAA, 0x44444444])

if __name__ == "__main__":
    unittest.main()
