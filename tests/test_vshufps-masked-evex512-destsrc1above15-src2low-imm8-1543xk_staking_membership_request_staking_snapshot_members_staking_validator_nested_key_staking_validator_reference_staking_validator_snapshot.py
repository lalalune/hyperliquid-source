import struct, sys, unittest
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
def pack_f(vals):
    out = 0
    for i, v in enumerate(vals): out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out
def unpack_f(value):
    return list(struct.unpack("<16f", value.to_bytes(64, "little")))
SRC1 = [i + 0.5 for i in range(16)]
SRC2 = [100.5 + i for i in range(16)]
SRC2B = [200.25 + i for i in range(16)]
OLD = [-1000.5 - i for i in range(16)]
def model(src2, src1, old, mask, z, imm):
    shuffled = [0] * 16
    for chunk in range(4):
        base = 4 * chunk
        shuffled[base] = src1[base + (imm & 3)]
        shuffled[base + 1] = src1[base + (imm >> 2 & 3)]
        shuffled[base + 2] = src2[base + (imm >> 4 & 3)]
        shuffled[base + 3] = src2[base + (imm >> 6 & 3)]
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(shuffled[lane])
        elif z: out.append(0.0)
        else: out.append(old[lane])
    return pack_f(out)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2LowImm8(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,92,66,198,204,150],17,4,77122),([98,225,92,194,198,204,150],17,4,77130),([98,225,124,65,198,192,27],16,0,14081),([98,65,4,199,198,255,232],31,15,119295),([98,65,20,69,198,193,78],24,9,40405),([98,225,116,67,198,226,0],20,2,275),([98,193,52,196,198,211,255],18,11,130972),([98,225,108,70,198,255,97],23,7,49958),([98,65,76,193,198,230,18],28,14,9577),([98,193,12,71,198,216,224],19,8,115175),([98,97,84,194,198,211,15],26,3,8026),([98,65,36,69,198,244,120],30,12,61877)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshufps", ("x", a), ("x", b), 4, cc, 7))
                base = [98,225,92,66,198,204,150]
                bad = []
                for idx, val in [(1,241),(1,161),(1,227),(1,224),(1,226),(2,220),(2,93),(2,94),(2,95),(2,88),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,197),(4,199),(4,0),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_f(OLD), 20: pack_f(SRC1), 4: pack_f(SRC2)})
                    m.step(dec(mod, [98,225,92,66,198,204,150]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 0, 0x96), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC2, SRC1, OLD, mask, 0, 0x96) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack_f(OLD), 20: pack_f(SRC1), 4: pack_f(SRC2)})
                    m.step(dec(mod, [98,225,92,194,198,204,150]))
                    self.assertEqual(m.zmm[17], model(SRC2, SRC1, OLD, mask, 1, 0x96), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack_f(OLD), 15: pack_f(SRC2B)})
                m.step(dec(mod, [98,65,4,199,198,255,232])); self.assertEqual(m.zmm[31], model(SRC2B, OLD, OLD, ALL, 1, 0xE8))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack_f(OLD), 0: pack_f(SRC2)})
                m.step(dec(mod, [98,225,124,65,198,192,27])); self.assertEqual(m.zmm[16], model(SRC2, OLD, OLD, 0x5555, 0, 0x1B))
                m = machine(mod, k={5: 0xAAAA}, zmm={24: pack_f(OLD), 29: pack_f(SRC1), 9: pack_f(SRC2B)})
                m.step(dec(mod, [98,65,20,69,198,193,78])); self.assertEqual(m.zmm[24], model(SRC2B, SRC1, OLD, 0xAAAA, 0, 0x4E))
                m = machine(mod, k={2: ALL}, zmm={26: pack_f(OLD), 21: pack_f(SRC1), 3: pack_f(SRC2)})
                m.step(dec(mod, [98,97,84,194,198,211,15])); self.assertEqual(m.zmm[26], model(SRC2, SRC1, OLD, ALL, 1, 0x0F))
                # dest aliases first source (zmm17): read before write
                m = machine(mod, k={2: ALL}, zmm={17: pack_f(SRC1), 4: pack_f(SRC2)})
                m.step(dec(mod, [98,225,116,66,198,204,150])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, ALL, 0, 0x96))
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack_f(SRC1), 4: pack_f(SRC2)})
                m.step(dec(mod, [98,225,116,66,198,204,150])); self.assertEqual(m.zmm[17], model(SRC2, SRC1, SRC1, 0xAAAA, 0, 0x96))
    def test_anchors(self):
        for mod in MODULES:
            # imm8=0x96 per 128-bit chunk: src1[2], src1[1], src2[1], src2[2]
            m = machine(mod, k={2: ALL}, zmm={17: pack_f(OLD), 20: pack_f(SRC1), 4: pack_f(SRC2)})
            m.step(dec(mod, [98,225,92,66,198,204,150]))
            self.assertEqual(unpack_f(m.zmm[17]), [2.5, 1.5, 101.5, 102.5, 6.5, 5.5, 105.5, 106.5, 10.5, 9.5, 109.5, 110.5, 14.5, 13.5, 113.5, 114.5])
            m = machine(mod, k={2: 0}, zmm={17: pack_f(OLD), 20: pack_f(SRC1), 4: pack_f(SRC2)})
            m.step(dec(mod, [98,225,92,66,198,204,150])); self.assertEqual(m.zmm[17], pack_f(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack_f(OLD), 20: pack_f(SRC1), 4: pack_f(SRC2)})
            m.step(dec(mod, [98,225,92,194,198,204,150])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack_f(OLD), 20: pack_f(SRC1), 4: pack_f(SRC2)})
            m.step(dec(mod, [98,225,92,66,198,204,150]))
            self.assertEqual(unpack_f(m.zmm[17]), OLD[:15] + [114.5])
if __name__ == "__main__": unittest.main()
