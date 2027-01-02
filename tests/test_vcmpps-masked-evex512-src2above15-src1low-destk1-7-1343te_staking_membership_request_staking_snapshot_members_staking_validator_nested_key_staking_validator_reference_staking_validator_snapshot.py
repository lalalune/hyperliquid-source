import math, struct, sys, unittest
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
# float32 bit patterns: 1.0, -1.0, +0, -0, +inf, -inf, qNaN, 1.0, 2.5, -2.5, min subnormal, 1.5, sNaN, -inf, +inf, +0
SRC1 = [0x3F800000, 0xBF800000, 0x00000000, 0x80000000, 0x7F800000, 0xFF800000, 0x7FC00000, 0x3F800000, 0x40200000, 0xC0200000, 0x00000001, 0x3FC00000, 0x7F800001, 0xFF800000, 0x7F800000, 0x00000000]
# 1.0, +0, -0, +0, +inf, +inf, 1.0, qNaN, 2.0, -2.0, +0, 1.5, 1.0, -inf, -inf, -1.0
SRC2 = [0x3F800000, 0x00000000, 0x80000000, 0x00000000, 0x7F800000, 0x7F800000, 0x3F800000, 0xFFC00000, 0x40000000, 0xC0000000, 0x00000000, 0x3FC00000, 0x3F800000, 0xFF800000, 0xFF800000, 0xBF800000]
def f32(bits): return struct.unpack("<f", struct.pack("<I", bits))[0]
def model(s1, s2, writemask, imm):
    out = 0
    for lane in range(16):
        a, b = f32(s1[lane]), f32(s2[lane])
        unord = math.isnan(a) or math.isnan(b)
        # independent predicate-name table, imm8 0-31
        names = ["eq_oq","lt_os","le_os","unord_q","neq_uq","nlt_us","nle_us","ord_q","eq_uq","nge_us","ngt_us","false_oq","neq_oq","ge_os","gt_os","true_uq","eq_os","lt_oq","le_oq","unord_s","neq_us","nlt_uq","nle_uq","ord_s","eq_us","nge_uq","ngt_uq","false_os","neq_os","ge_oq","gt_oq","true_us"]
        name = names[imm]
        base = name.split("_")[0]
        unordered_true = name.endswith(("_uq", "_us")) or base == "unord"
        if base == "eq": bit = a == b
        elif base == "lt": bit = a < b
        elif base == "le": bit = a <= b
        elif base == "unord": bit = unord
        elif base == "neq": bit = a != b
        elif base == "nlt": bit = a >= b
        elif base == "nle": bit = a > b
        elif base == "ord": bit = not unord
        elif base == "nge": bit = a < b
        elif base == "ngt": bit = a <= b
        elif base == "false": bit = False
        elif base == "ge": bit = a >= b
        elif base == "gt": bit = a > b
        elif base == "true": bit = True
        else: raise AssertionError(name)
        if unord and base not in ("unord", "ord"):
            bit = unordered_true
        if bit and (writemask >> lane) & 1: out |= 1 << lane
    return out
FULL = (1 << 16) - 1
class MaskedReg512Src2Above15Src1LowDestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,177,100,75,194,209,0],2,('x',17),51),([98,177,124,73,194,200,1],1,('x',16),513),([98,145,4,79,194,255,7],7,('x',31),3831),([98,177,100,75,194,209,31],2,('x',17),15923),([98,177,84,77,194,220,8],3,('x',20),4181),([98,145,12,77,194,237,15],5,('x',29),7909),([98,177,116,78,194,227,16],4,('x',19),8214),([98,177,76,74,194,246,24],6,('x',22),12386),([98,177,44,74,194,213,30],2,('x',21),15522),([98,177,68,79,194,200,31],1,('x',16),15991),([98,177,4,73,194,248,3],7,('x',16),1777),([98,177,100,75,194,217,19],3,('x',17),9779)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcmpps", ("k", a), b, 16, cc, 7))
                base = [98,177,100,75,194,209,0]
                bad = []
                for idx, val in [(1,49),(1,241),(1,161),(1,178),(1,176),(1,179),(2,228),(2,96),(2,101),(2,102),(2,103),(3,203),(3,11),(3,43),(3,107),(3,91),(3,67),(3,72),(4,193),(4,0),(4,31),(5,81),(5,145),(5,193),(6,32),(6,128),(6,255)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in range(32):
                    for mask in [0, FULL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        m = machine(mod, k={2: FULL, 3: mask}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                        m.step(dec(mod, [98,177,100,75,194,209,imm]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, mask, imm), (imm, hex(mask)))
                        self.assertEqual(m.k[3], mask)
                m = machine(mod, k={1: FULL}, zmm={0: pack(SRC1), 16: pack(SRC2)})
                m.step(dec(mod, [98,177,124,73,194,200,1])); self.assertEqual(m.k[1], model(SRC1, SRC2, FULL, 1))
                m = machine(mod, k={7: 0xAAAA}, zmm={15: pack(SRC1), 31: pack(SRC2)})
                m.step(dec(mod, [98,145,4,79,194,255,7])); self.assertEqual(m.k[7], model(SRC1, SRC2, 0xAAAA, 7))
                m = machine(mod, k={5: 0x5555}, zmm={5: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98,177,84,77,194,220,8])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0x5555, 8))
                m = machine(mod, k={5: FULL}, zmm={14: pack(SRC2), 29: pack(SRC1)})
                m.step(dec(mod, [98,145,12,77,194,237,15])); self.assertEqual(m.k[5], model(SRC2, SRC1, FULL, 15))
                # dest equals writemask: writemask read before write
                m = machine(mod, k={3: 0xF0F0}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,177,100,75,194,217,19])); self.assertEqual(m.k[3], model(SRC1, SRC2, 0xF0F0, 19))
                m = machine(mod, k={2: 0x0FF0}, zmm={10: pack(SRC1), 21: pack(SRC2)})
                m.step(dec(mod, [98,177,44,74,194,213,30])); self.assertEqual(m.k[2], model(SRC1, SRC2, 0x0FF0, 30))
    def test_anchors(self):
        for mod in MODULES:
            # NaN (quiet lane 6, signaling lane 12) unordered behaviour per predicate
            for imm, want_bit in [(0,0),(1,0),(2,0),(3,1),(4,1),(5,1),(6,1),(7,0),(8,1),(9,1),(10,1),(11,0),(12,0),(13,0),(14,0),(15,1),(16,0),(17,0),(18,0),(19,1),(20,1),(21,1),(22,1),(23,0),(24,1),(25,1),(26,1),(27,0),(28,0),(29,0),(30,0),(31,1)]:
                m = machine(mod, k={3: FULL}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,177,100,75,194,209,imm]))
                self.assertEqual((m.k[2] >> 6) & 1, want_bit, imm)
                self.assertEqual((m.k[2] >> 12) & 1, want_bit, imm)
            # -0 equals +0 (lanes 2,3): eq/le/ge true, lt/gt/neq_oq false
            for imm, want in [(0,1),(1,0),(2,1),(12,0),(13,1),(14,0)]:
                m = machine(mod, k={3: FULL}, zmm={3: pack(SRC1), 17: pack(SRC2)})
                m.step(dec(mod, [98,177,100,75,194,209,imm]))
                self.assertEqual((m.k[2] >> 2) & 1, want, imm)
                self.assertEqual((m.k[2] >> 3) & 1, want, imm)
            # +inf == +inf lane 4, -inf < +inf lane 5, +inf > -inf lane 14
            m = machine(mod, k={3: FULL}, zmm={3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,100,75,194,209,0])); self.assertEqual((m.k[2] >> 4) & 1, 1)
            m = machine(mod, k={3: FULL}, zmm={3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,100,75,194,209,1])); self.assertEqual((m.k[2] >> 5) & 1, 1); self.assertEqual((m.k[2] >> 14) & 1, 0)
            m = machine(mod, k={2: FULL, 3: 0}, zmm={3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,100,75,194,209,15])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: FULL, 3: 1 << 15}, zmm={3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,100,75,194,209,31])); self.assertEqual(m.k[2], 1 << 15)
            m = machine(mod, k={3: 0xAAAA}, zmm={3: pack(SRC1), 17: pack(SRC2)})
            m.step(dec(mod, [98,177,100,75,194,209,11])); self.assertEqual(m.k[2], 0)
if __name__ == "__main__": unittest.main()
