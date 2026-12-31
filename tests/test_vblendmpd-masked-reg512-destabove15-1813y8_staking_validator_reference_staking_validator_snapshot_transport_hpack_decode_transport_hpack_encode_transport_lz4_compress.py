import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]
MN = "vblendmpd"; W = 1; LANES = 8; BITS = 64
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
def enc(dest, src1, src2, k, z):
    p0 = (0 if dest & 8 else 0x80) | (0 if src2 & 16 else 0x40) | (0 if src2 & 8 else 0x20) | 0x02
    p1 = (W << 7) | ((~src1 & 15) << 3) | 0x05
    p2 = (z << 7) | 0x40 | (0 if src1 & 16 else 8) | k
    return [0x62, p0, p1, p2, 0x65, 0xC0 | ((dest & 7) << 3) | (src2 & 7)]
def lanes_val(base):
    out = 0
    for i in range(LANES): out |= ((base + i * 0x11111111) & ((1 << BITS) - 1)) << (BITS * i)
    return out
S1 = lanes_val(0x10203040); S2 = lanes_val(0xA0B0C0D0); OLD = lanes_val(0x55555555)
def model(s1, s2, mask, z):
    out = 0
    for i in range(LANES):
        v = (s2 >> (BITS*i)) & ((1<<BITS)-1) if mask >> i & 1 else (0 if z else (s1 >> (BITS*i)) & ((1<<BITS)-1))
        out |= v << (BITS*i)
    return out
class MaskedReg512DestAbove15Blend(unittest.TestCase):
    def test_decode(self):
        # GNU as verified: dest17{k2} src1 zmm5 src2 zmm4; dest31{k7}{z}; dest16{k1}
        fixed = [([98, 226, 213, 74, 101, 204], 17, ('x', 4), 82), ([98, 34, 221, 199, 101, 252], 31, ('x', 20), 335), ([98, 226, 253, 73, 101, 192], 16, ('x', 0), 1)]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in fixed:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), (MN, ("x", a), b, 64, cc, 6))
                for dest, s1, s2, k, z in [(17,5,4,2,0),(31,20,20,7,1),(16,0,0,1,0),(17,5,31,2,0),(24,16,16,3,0),(25,9,9,5,1),(20,17,17,6,0),(30,28,28,4,0),(18,31,30,7,1)]:
                    r = dec(mod, enc(dest,s1,s2,k,z))
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc), (MN, ("x",dest), ("x",s2), 64, k | z<<3 | s1<<4))
                base = enc(17,5,4,2,0); bad = []
                muts = [(1,base[1]|0x10),(1,base[1]&~2),(1,base[1]|1),(1,base[1]|8),(2,base[2]^0x80),(2,base[2]&~4),(2,base[2]|2),(2,base[2]&~1),(3,base[3]&~7),(3,base[3]|0x10),(3,base[3]&~0x40),(3,base[3]|0x20),(3,base[3]|0x80),(4,0x64),(4,0x66),(5,0x4C),(5,0x0C),(5,0x8C)]
                # note (3,|0x80) is {z} valid, drop it
                muts = [m for m in muts if not (m[0]==3 and m[1]==(base[3]|0x80))]
                for idx,val in muts:
                    b=list(base); b[idx]=val; bad.append(b)
                bad.append([0x66]+base); bad.append([0x48]+base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                full = (1 << LANES) - 1
                for mask in [0, full, 0xAAAA & full, 0x5555 & full, (1 << (LANES-1)) | 1, 0x0FF0 & full, full << 4, (1<<32)-1]:
                    for z in (0,1):
                        m = machine(mod, k={2:mask}, zmm={17: OLD | (0xFF<<512), 5:S1, 4:S2})
                        m.step(dec(mod, enc(17,5,4,2,z)))
                        self.assertEqual(m.zmm[17], model(S1,S2,mask,z), (hex(mask),z))
                        self.assertEqual(m.xmm[17], model(S1,S2,mask,z) & ((1<<128)-1))
                # aliasing dest=src1=src2, and dest=src2
                m = machine(mod, k={6:0xB0B0}, zmm={20:S1})
                m.step(dec(mod, enc(20,20,20,6,0))); self.assertEqual(m.zmm[20], model(S1,S1,0xB0B0,0))
                m = machine(mod, k={7:0xF0F0}, zmm={31:OLD, 20:S1})
                m.step(dec(mod, enc(31,20,31,7,1))); self.assertEqual(m.zmm[31], model(S1,OLD,0xF0F0,1))
if __name__ == "__main__": unittest.main()
