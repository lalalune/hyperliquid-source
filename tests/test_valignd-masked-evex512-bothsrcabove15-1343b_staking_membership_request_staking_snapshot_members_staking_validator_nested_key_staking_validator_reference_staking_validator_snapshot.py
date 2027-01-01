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
BITS = 32; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S2 = [19088743, 2309737967, 2863311530, 1431655765, 4278255360, 252645135, 2147483649, 3735928559, 286331153, 572662306, 858993459, 1145324612, 1717986918, 2004318071, 2290649224, 2576980377]
S3 = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 19088743, 2309737967, 2863311530, 1431655765, 4278255360, 252645135, 2147483649, 3405691582]
OLD = [19088743, 4041331395, 324508639, 610839776, 4294901760, 65535, 2779096485, 1515870810, 305419896, 2427178479, 253635900, 1264216440, 2275849668, 3554865408, 4278233685, 16733610]
def model(s1, s2, old, mask, z, imm):
    concat = list(s2) + list(s1)
    shift = imm & 15
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(concat[lane + shift])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 117, 66, 3, 210, 150], 2, ('x', 18), 72034, 7), ([98, 179, 117, 194, 3, 210, 228], 2, ('x', 18), 73290, 7), ([98, 51, 5, 199, 3, 248, 0], 15, ('x', 16), 126991, 7), ([98, 147, 125, 65, 3, 199, 255], 0, ('x', 31), 69617, 7), ([98, 51, 53, 67, 3, 204, 78], 9, ('x', 20), 103651, 7), ([98, 19, 93, 197, 3, 197, 147], 8, ('x', 29), 84285, 7), ([98, 179, 29, 70, 3, 251, 39], 7, ('x', 19), 115318, 7), ([98, 179, 13, 68, 3, 221, 108], 3, ('x', 21), 124612, 7), ([98, 51, 101, 66, 3, 230, 177], 12, ('x', 22), 80658, 7), ([98, 179, 117, 65, 3, 201, 128], 1, ('x', 17), 71681, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("valignd", ("x", a), b, 64, cc, size))
                base = [98, 179, 117, 66, 3, 210, 150]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 178), (1, 163), (1, 243), (1, 187), (1, 183), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 2), (4, 4), (4, 252), (4, 0), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 131071]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S2), 18: pack(S3)})
                    m.step(dec(mod, [98, 179, 117, 66, 3, 210, 150]))
                    self.assertEqual(m.zmm[2], model(S2, S3, OLD, mask, 0, 0x96), hex(mask))
                    self.assertEqual(m.xmm[2], model(S2, S3, OLD, mask, 0, 0x96) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S2), 18: pack(S3)})
                    m.step(dec(mod, [98, 179, 117, 194, 3, 210, 228]))
                    self.assertEqual(m.zmm[2], model(S2, S3, OLD, mask, 1, 0xE4), hex(mask))
                for imm in (0x00, 0xFF, 0x96, 0xE4, 0x80, 0x01, 0xFE, 0x6C, 0xB1, 0x93, 0x4E, 0x27):
                    raw = list([98, 179, 117, 66, 3, 210, 150]); raw[6] = imm
                    m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(S2), 18: pack(S3)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[2], model(S2, S3, OLD, 0xFFFF, 0, imm), hex(imm))
                m = machine(mod, k={7: 0xF0F0}, zmm={15: pack(OLD), 31: pack(S2), 16: pack(S3)})
                m.step(dec(mod, [98, 51, 5, 199, 3, 248, 0]))
                self.assertEqual(m.zmm[15], model(S2, S3, OLD, 0xF0F0, 1, 0x00))
                m = machine(mod, k={1: 0x0FF0}, zmm={0: pack(OLD), 16: pack(S2), 31: pack(S3)})
                m.step(dec(mod, [98, 147, 125, 65, 3, 199, 255]))
                self.assertEqual(m.zmm[0], model(S2, S3, OLD, 0x0FF0, 0, 0xFF))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 25: pack(S2), 20: pack(S3)})
                m.step(dec(mod, [98, 51, 53, 67, 3, 204, 78]))
                self.assertEqual(m.zmm[9], model(S2, S3, OLD, 0xAAAA, 0, 0x4E))
                m = machine(mod, k={1: 0xB0B0}, zmm={1: pack(OLD), 17: pack(S2)})
                m.step(dec(mod, [98, 179, 117, 65, 3, 201, 128]))
                self.assertEqual(m.zmm[1], model(S2, S2, OLD, 0xB0B0, 0, 0x80))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x00 (and 0x10, imm & 15) copies second source (r/m) into masked lanes
            for imm in (0x00, 0x10, 0xF0):
                m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(S2), 18: pack(S3)})
                raw = list([98, 179, 117, 66, 3, 210, 150]); raw[6] = imm
                m.step(dec(mod, raw))
                self.assertEqual(m.zmm[2], pack(S3), hex(imm))
            # imm 0x01: second source shifted by one dword, top lane from first source[0]
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(S2), 18: pack(S3)})
            raw = list([98, 179, 117, 66, 3, 210, 150]); raw[6] = 0x01
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[2], pack(S3[1:] + S2[:1]))
            # imm 0x0F: only second source[15] remains, rest first source[0:15]
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(S2), 18: pack(S3)})
            raw = list([98, 179, 117, 66, 3, 210, 150]); raw[6] = 0x0F
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[2], pack(S3[15:] + S2[:15]))
            # merging keeps old lanes where mask clear
            m = machine(mod, k={2: 0xFF00}, zmm={2: pack(OLD), 17: pack(S2), 18: pack(S3)})
            raw = list([98, 179, 117, 66, 3, 210, 150]); raw[6] = 0x00
            m.step(dec(mod, raw))
            self.assertEqual(m.zmm[2], pack(OLD[:8] + S3[8:]))
if __name__ == "__main__": unittest.main()
