import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re8_quorum_count115  # noqa: E402
import ripemd160_precompile_115  # noqa: E402
import risk_position_update115  # noqa: E402
import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
MODULES = [re8_quorum_count115, ripemd160_precompile_115, risk_position_update115, staking_admission_gate115, staking_listed_set115]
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
def pack_q(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
# lanes: QNaN, +0, -0, +inf, -inf, +denormal, negative finite, SNaN
LANES = [0x7FF8000000000001, 0x0000000000000000, 0x8000000000000000, 0x7FF0000000000000, 0xFFF0000000000000, 0x0000000000000001, 0xBFF8000000000000, 0x7FF4000000000001]
def cls_bits(bits):
    sign, exp, frac = bits >> 63, bits >> 52 & 0x7FF, bits & ((1 << 52) - 1)
    if exp == 0x7FF and frac: return 0x01 if frac >> 51 & 1 else 0x80
    if exp == 0x7FF: return 0x10 if sign else 0x08
    if exp == 0 and frac == 0: return 0x04 if sign else 0x02
    out = 0x20 if exp == 0 else 0
    return out | (0x40 if sign else 0)
def model(lanes, old, mask, imm8):
    out = 0
    for lane in range(8):
        bit = (1 if cls_bits(lanes[lane]) & imm8 else 0) if mask >> lane & 1 else (old >> lane & 1)
        out |= bit << lane
    return out
class MaskedReg512SrcAbove15KDest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,179,253,75,102,209,85], 2, 17, 683), ([98,179,253,73,102,200,255], 1, 16, 2041), ([98,147,253,79,102,255,1], 7, 31, 15), ([98,179,253,77,102,220,129], 3, 20, 1037), ([98,147,253,78,102,224,60], 4, 24, 486), ([98,147,253,74,102,237,165], 5, 29, 1322), ([98,179,253,76,102,242,15], 6, 18, 124), ([98,147,253,79,102,215,128], 2, 31, 1031), ([98,179,253,79,102,201,2], 1, 17, 23), ([98,179,253,73,102,248,64], 7, 16, 513), ([98,179,253,75,102,222,24], 3, 22, 195)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfpclasspd", ("k", a), ("x", b), 8, cc, 7))
                base = [98,179,253,75,102,209,85]
                bad = []
                for idx, val in [(1,243),(1,51),(1,163),(1,183),(1,178),(1,176),(2,125),(2,252),(2,254),(2,249),(2,189),(3,203),(3,11),(3,43),(3,107),(3,91),(3,67),(3,72),(4,101),(4,103),(4,0),(5,193),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm8 in [0, 0xFF, 0x55, 0xAA, 0x81, 0x3C]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x01, 0x80]:
                        for old in [0, 0xFF, 0xA5, 0x5A]:
                            raw = [98,179,253,75,102,209,imm8]
                            m = machine(mod, k={2: old, 3: mask}, zmm={17: pack_q(LANES)})
                            m.step(dec(mod, raw))
                            self.assertEqual(m.k[2], model(LANES, old, mask, imm8), (hex(imm8), hex(mask), hex(old)))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack_q(LANES)})
                m.step(dec(mod, [98,147,253,79,102,255,0xFF])); self.assertEqual(m.k[7], 0xFF)
                m = machine(mod, k={1: 0xFF}, zmm={16: pack_q(LANES)})
                m.step(dec(mod, [98,179,253,73,102,200,0x00])); self.assertEqual(m.k[1], 0)
    def test_anchors(self):
        for mod in MODULES:
            # each single imm bit picks exactly its lane
            for i in range(8):
                m = machine(mod, k={3: 0xFF}, zmm={17: pack_q(LANES)})
                m.step(dec(mod, [98,179,253,75,102,209,1 << i])); self.assertEqual(m.k[2], 1 << i, i)
            # imm 0xff, full mask: all lanes match their class
            m = machine(mod, k={3: 0xFF}, zmm={17: pack_q(LANES)})
            m.step(dec(mod, [98,179,253,75,102,209,0xFF])); self.assertEqual(m.k[2], 0xFF)
            # mask 0 merging preserves old dest, bits above 7 zeroed
            m = machine(mod, k={2: 0x1AB, 3: 0}, zmm={17: pack_q(LANES)})
            m.step(dec(mod, [98,179,253,75,102,209,0xFF])); self.assertEqual(m.k[2], 0xAB)
            # alternating mask: set lanes computed, clear lanes preserved
            m = machine(mod, k={2: 0xFF, 3: 0xAA}, zmm={17: pack_q(LANES)})
            m.step(dec(mod, [98,179,253,75,102,209,0x00])); self.assertEqual(m.k[2], 0x55)
            # dest aliases writemask: mask/old read before write
            m = machine(mod, k={2: 0xAA}, zmm={17: pack_q(LANES)})
            m.step(dec(mod, [98,179,253,74,102,209,0xFF])); self.assertEqual(m.k[2], 0xAA)
            m = machine(mod, k={2: 0xAA}, zmm={17: pack_q(LANES)})
            m.step(dec(mod, [98,179,253,74,102,209,0x00])); self.assertEqual(m.k[2], 0)
            # negative denormal matches bits 5 and 6; positive normal matches none
            lanes = [0x8000000000000001, 0x3FF0000000000000] + [0] * 6
            for imm8, want in [(0x20, 0x01), (0x40, 0x01), (0x60, 0x01), (0xFF, 0xFD)]:
                m = machine(mod, k={3: 0xFF}, zmm={17: pack_q(lanes)})
                m.step(dec(mod, [98,179,253,75,102,209,imm8])); self.assertEqual(m.k[2], want, hex(imm8))
if __name__ == "__main__": unittest.main()
