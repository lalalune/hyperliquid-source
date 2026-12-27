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

class VpternlogTests(unittest.TestCase):
    def test_xor_and_majority_style_lookup(self):
        machine = make()
        machine.xmm[1] = 0xFF00FF00FF00FF00FF00FF00FF00FF00
        machine.xmm[2] = 0xF0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0
        machine.xmm[3] = 0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC
        row = target.decode(window(evex(3, 0, 2, 0x25, 0xCB, 0x96)), 0x1000)
        self.assertEqual(row.op, "vpternlogd")
        machine.step(row)
        self.assertEqual(machine.xmm[1],
                         0xFF00FF00FF00FF00FF00FF00FF00FF00
                         ^ 0xF0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0
                         ^ 0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC)
        machine.xmm[1] = 0xFF00FF00
        machine.xmm[2] = 0xF0F0F0F0
        machine.xmm[3] = 0x0F0F0F0F
        machine.step(target.decode(window(evex(3, 0, 2, 0x25, 0xCB, 0xE0)), 0x1000))
        self.assertEqual(machine.xmm[1], 0xFF00FF00 & 0xFFFFFFFF)
    def test_qword_masked_zeroing_and_merging(self):
        machine = make()
        machine.xmm[1] = pack([0x11111111, 0x22222222, 0x33333333, 0x44444444], 4)
        machine.xmm[2] = 0
        machine.xmm[3] = 0
        machine.kregs[1] = 0b0101
        row = target.decode(window(evex(3, 0, 2, 0x25, 0xCB, 0xFF, aaa=1, z=1)), 0x1000)
        machine.step(row)
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xFFFFFFFF, 0, 0xFFFFFFFF, 0])
        machine.xmm[1] = pack([0x11111111, 0x22222222, 0x33333333, 0x44444444], 4)
        machine.step(target.decode(window(evex(3, 0, 2, 0x25, 0xCB, 0xFF, aaa=1)), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4),
                         [0xFFFFFFFF, 0x22222222, 0xFFFFFFFF, 0x44444444])
        machine.xmm[1] = 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        machine.xmm[2] = 0x55555555555555555555555555555555
        machine.xmm[3] = (1 << 128) - 1
        row = target.decode(window(evex(3, 1, 2, 0x25, 0xCB, 0x80)), 0x1000)
        self.assertEqual(row.op, "vpternlogq")
        machine.step(row)
        self.assertEqual(machine.xmm[1],
                         0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
                         & 0x55555555555555555555555555555555)
    def test_broadcast_dword(self):
        machine = make()
        machine.memory = Mem({0x3000: 0x12345678})
        machine.regs[0] = 0x3000
        machine.xmm[1] = 0
        machine.xmm[2] = 0
        machine.step(target.decode(window(evex(3, 0, 2, 0x25, 0x08, 0xAA, b=1)), 0x1000))
        self.assertEqual(lanes(machine.xmm[1], 4), [0x12345678] * 4)

if __name__ == "__main__":
    unittest.main()
