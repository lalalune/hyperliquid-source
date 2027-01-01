import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]
class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")
def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC = [268435456, 554766609, 841097762, 1127428915, 1413760068, 1700091221, 1986422374, 2272753527, 2559084680, 2845415833, 3131746986, 3418078139, 3704409292, 3990740445, 4277071598, 4563402751]
OLD = [4026531840, 4043374849, 4060217858, 4077060867, 4093903876, 4110746885, 4127589894, 4144432903, 4161275912, 4178118921, 4194961930, 4211804939, 4228647948, 4245490957, 4262333966, 4279176975]
def model(src, old, mask, z, imm):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            sel = (lane & ~3) | (imm >> (2 * (lane & 3)) & 3)
            out.append(src[sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15Imm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 125, 74, 112, 209, 27], 2, ('x', 17), 14098, 7), ([98, 177, 125, 202, 112, 209, 27], 2, ('x', 17), 14106, 7), ([98, 17, 125, 207, 112, 255, 228], 15, ('x', 31), 117247, 7), ([98, 177, 125, 73, 112, 192, 0], 0, ('x', 16), 257, 7), ([98, 49, 125, 75, 112, 204, 57], 9, ('x', 20), 29507, 7), ([98, 17, 125, 205, 112, 197, 255], 8, ('x', 29), 131037, 7), ([98, 177, 125, 78, 112, 251, 147], 7, ('x', 19), 75574, 7), ([98, 177, 125, 76, 112, 221, 78], 3, ('x', 21), 40276, 7), ([98, 49, 125, 74, 112, 230, 177], 12, ('x', 22), 90978, 7), ([98, 177, 125, 73, 112, 201, 39], 1, ('x', 17), 20241, 7), ([98, 145, 125, 73, 112, 232, 216], 5, ('x', 24), 110977, 7), ([98, 49, 125, 79, 112, 208, 108], 10, ('x', 16), 55559, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufd", ("x", a), b, 64, cc, size))
                base = [98, 177, 125, 74, 112, 209, 27]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (1, 181), (2, 253), (2, 121), (2, 117), (2, 124), (2, 126), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 113), (4, 114), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 255, 1114111, 4660]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 125, 74, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 177, 125, 202, 112, 209, 27]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, 0x1B), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={31: pack(SRC)})
                m.step(dec(mod, [98, 17, 125, 207, 112, 255, 228]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 0xFFFF, 1, 0xE4))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(SRC)})
                m.step(dec(mod, [98, 177, 125, 73, 112, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC, [0] * 16, 0x5555, 0, 0x00))
                m = machine(mod, k={3: 0xAAAA}, zmm={20: pack(SRC)})
                m.step(dec(mod, [98, 49, 125, 75, 112, 204, 57]))
                self.assertEqual(m.zmm[9], model(SRC, [0] * 16, 0xAAAA, 0, 0x39))
                m = machine(mod, k={5: 0xFFFF}, zmm={29: pack(SRC)})
                m.step(dec(mod, [98, 17, 125, 205, 112, 197, 255]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 0xFFFF, 1, 0xFF))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x1B = 00 01 10 11: lane0<-src3, lane1<-src2,
            # lane2<-src1, lane3<-src0 within each 128-bit lane
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 125, 74, 112, 209, 27]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC[3])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, SRC[2])
            self.assertEqual((m.zmm[2] >> 64) & 0xFFFFFFFF, SRC[1])
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, SRC[0])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFF, SRC[7])
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, SRC[12])
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 125, 74, 112, 209, 27]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, SRC[2])
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 125, 74, 112, 209, 27]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 177, 125, 202, 112, 209, 27]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
