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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC1 = [268435456, 268435457, 268435458, 268435459, 268435460, 268435461, 268435462, 268435463, 268435464, 268435465, 268435466, 268435467, 268435468, 268435469, 268435470, 268435471]
SRC2 = [2147483648, 4294967295, 0, 1, 3735928559, 3405691582, 305419896, 2596069104, 16909060, 84281096, 151653132, 219025168, 2779096485, 1515870810, 4294967294, 2]
OLD = [3758096384, 3758096385, 3758096386, 3758096387, 3758096388, 3758096389, 3758096390, 3758096391, 3758096392, 3758096393, 3758096394, 3758096395, 3758096396, 3758096397, 3758096398, 3758096399]
def model(src, old, mask, z, imm):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            sel = (lane & ~3) | ((imm >> (2 * (lane & 3))) & 3)
            out.append(src[sel] & ((1 << 32) - 1))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack32(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 125, 74, 112, 209, 27], 2, ("x", 17), 2 | 27 << 4, 7), ([98, 177, 125, 202, 112, 209, 27], 2, ("x", 17), 10 | 27 << 4, 7), ([98, 17, 125, 207, 112, 255, 228], 15, ("x", 31), 15 | 228 << 4, 7), ([98, 177, 125, 73, 112, 192, 0], 0, ("x", 16), 1, 7), ([98, 49, 125, 75, 112, 204, 78], 9, ("x", 20), 3 | 78 << 4, 7), ([98, 17, 125, 205, 112, 197, 255], 8, ("x", 29), 13 | 255 << 4, 7), ([98, 177, 125, 78, 112, 251, 57], 7, ("x", 19), 6 | 57 << 4, 7), ([98, 177, 125, 76, 112, 221, 165], 3, ("x", 21), 4 | 165 << 4, 7), ([98, 49, 125, 74, 112, 230, 90], 12, ("x", 22), 2 | 90 << 4, 7), ([98, 177, 125, 73, 112, 201, 195], 1, ("x", 17), 1 | 195 << 4, 7), ([98, 145, 125, 73, 112, 232, 60], 5, ("x", 24), 1 | 60 << 4, 7), ([98, 49, 125, 79, 112, 208, 15], 10, ("x", 16), 7 | 15 << 4, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufd", ("x", a), b, 16, cc, size))
                base = [98, 177, 125, 74, 112, 209, 27]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 241), (1, 161), (1, 185), (2, 124), (2, 126), (2, 127), (2, 253), (2, 109), (2, 121), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 0), (4, 255), (4, 113), (4, 111), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x00, 0x1B, 0xE4, 0xFF, 0x4E, 0x39, 0xA5, 0x5A, 0xC3, 0x3C]:
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: mask}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
                        m.step(dec(mod, [98, 177, 125, 74, 112, 209, imm]))
                        self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0, imm) & ((1 << 128) - 1), (imm, hex(mask)))
                        m = machine(mod, k={2: mask}, zmm={2: pack32(OLD), 17: pack32(SRC2)})
                        m.step(dec(mod, [98, 177, 125, 202, 112, 209, imm]))
                        self.assertEqual(m.zmm[2], model(SRC2, OLD, mask, 1, imm), (imm, hex(mask)))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack32(OLD), 31: pack32(SRC2)})
                m.step(dec(mod, [98, 17, 125, 207, 112, 255, 228]))
                self.assertEqual(m.zmm[15], model(SRC2, OLD, 0xFFFF, 1, 228))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack32(OLD), 16: pack32(SRC1)})
                m.step(dec(mod, [98, 177, 125, 73, 112, 192, 0]))
                self.assertEqual(m.zmm[0], model(SRC1, OLD, 0x5555, 0, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack32(OLD), 20: pack32(SRC2)})
                m.step(dec(mod, [98, 49, 125, 75, 112, 204, 78]))
                self.assertEqual(m.zmm[9], model(SRC2, OLD, 0xAAAA, 0, 78))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x1B reverses dwords within each 128-bit lane
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 125, 74, 112, 209, 0x1B]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [SRC1[(i & ~3) | (3 - (i & 3))] for i in range(16)])
            self.assertEqual(lanes[:4], [0x10000003, 0x10000002, 0x10000001, 0x10000000])
            self.assertEqual(lanes[12:], [0x1000000F, 0x1000000E, 0x1000000D, 0x1000000C])
            # imm 0xE4 is identity
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack32(OLD), 17: pack32(SRC2)})
            m.step(dec(mod, [98, 177, 125, 74, 112, 209, 0xE4]))
            self.assertEqual(m.zmm[2], pack32(SRC2))
            # imm 0x00 broadcasts dword 0 of each 128-bit lane, not lane 0 overall
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 125, 74, 112, 209, 0x00]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [SRC1[i & ~3] for i in range(16)])
            # imm 0xFF broadcasts dword 3 of each 128-bit lane
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 125, 74, 112, 209, 0xFF]))
            lanes = [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
            self.assertEqual(lanes, [SRC1[(i & ~3) | 3] for i in range(16)])
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 125, 74, 112, 209, 0x1B])); self.assertEqual(m.zmm[2], pack32(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 125, 202, 112, 209, 0x1B])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x8000}, zmm={2: pack32(OLD), 17: pack32(SRC1)})
            m.step(dec(mod, [98, 177, 125, 74, 112, 209, 0x1B]))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0x1000000C)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack32(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
