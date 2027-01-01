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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
SRC = [1069547520, 1075838976, 3217031168, 3223322624, 1053609165, 3201092813, 0, 2147483648, 2139095040, 4286578688, 2143289345, 2139095041, 1, 2147483649, 1120436224, 1042284544]
OLD = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 4294967295, 286331152]
def rnd(v, imm, mxcsr_rc=0):
    if v & 0x7F800000 == 0x7F800000:
        return v | 0x00400000 if v & 0x007FFFFF else v
    if not v & 0x7FFFFFFF: return v
    mode = mxcsr_rc if imm & 4 else imm & 3
    scaled = math.ldexp(struct.unpack("<f", struct.pack("<I", v))[0], imm >> 4)
    n = [round, math.floor, math.ceil, math.trunc][mode](scaled)
    if not n: return v & 0x80000000
    return struct.unpack("<I", struct.pack("<f", math.ldexp(float(n), -(imm >> 4))))[0]
def model(s, old, mask, z, imm, mxcsr_rc=0):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(rnd(s[lane], imm, mxcsr_rc))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 32) - 1))
    return pack(out)
BASE = [98, 179, 125, 74, 8, 210, 0]
BASEZ = [98, 179, 125, 202, 8, 210, 0]
def lanes(mod, imm, src=SRC, mask=65535, raw=None):
    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(src)})
    r = list(raw or BASE); r[6] = imm
    m.step(dec(mod, r))
    return [(m.zmm[2] >> (32 * i)) & ((1 << 32) - 1) for i in range(16)]
class MaskedReg512SrcAbove15Dest0_15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 125, 74, 8, 210, 0], 2, ('x', 18), 2, 7), ([98, 179, 125, 202, 8, 210, 16], 2, ('x', 18), 522, 7), ([98, 19, 125, 207, 8, 255, 255], 15, ('x', 31), 8175, 7), ([98, 179, 125, 73, 8, 192, 1], 0, ('x', 16), 33, 7), ([98, 51, 125, 75, 8, 204, 34], 9, ('x', 20), 1091, 7), ([98, 19, 125, 157, 8, 197, 51], 8, ('x', 29), 1661, 7), ([98, 179, 125, 78, 8, 251, 68], 7, ('x', 19), 2182, 7), ([98, 179, 125, 76, 8, 221, 88], 3, ('x', 21), 2820, 7), ([98, 51, 125, 154, 8, 230, 109], 12, ('x', 22), 3514, 7), ([98, 179, 125, 73, 8, 201, 114], 1, ('x', 17), 3649, 7), ([98, 147, 125, 201, 8, 232, 131], 5, ('x', 24), 4201, 7), ([98, 19, 125, 75, 8, 210, 144], 10, ('x', 26), 4611, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vrndscaleps", ("x", a), b, 16, cc, size))
                bad = []
                for idx, val in [(1, 243), (1, 163), (1, 178), (1, 177), (1, 176), (1, 187), (1, 183), (2, 253), (2, 117), (2, 121), (2, 124), (2, 126), (2, 127), (3, 10), (3, 106), (3, 234), (3, 66), (3, 72), (3, 90), (3, 58), (4, 7), (4, 9), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    try:
                        r = dec(mod, raw)
                    except Exception:
                        continue
                    self.assertNotEqual(r.op, "vrndscaleps", raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x0F, 0x10, 0x11, 0x22, 0x33, 0x44, 0x58, 0x6D, 0x7F, 0x80, 0x90, 0xA1, 0xF0, 0xFF]:
                    for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                        raw = list(BASE); raw[6] = imm
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1), (hex(imm), hex(mask)))
                        raw = list(BASEZ); raw[6] = imm
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1, imm), (hex(imm), hex(mask)))
                m = machine(mod, k={7: 65535}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 19, 125, 207, 8, 255, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 65535, 1, 0xFF))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(SRC)})
                m.step(dec(mod, [98, 179, 125, 73, 8, 192, 1]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0, 0x01))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 51, 125, 75, 8, 204, 34]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0, 0x22))
                m = machine(mod, k={5: 65535}, zmm={8: pack(OLD), 29: pack(SRC)})
                m.step(dec(mod, [98, 19, 125, 157, 8, 197, 51]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 65535, 1, 0x33))
                # {sae} (EVEX.b) changes no value
                self.assertEqual(lanes(mod, 0x00, raw=[98, 179, 125, 26, 8, 210, 0]), lanes(mod, 0x00))
                # imm8[2] selects MXCSR.RC when state is present
                m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 18: pack(SRC)})
                m.mxcsr = 1 << 13
                raw = list(BASE); raw[6] = 0x04
                m.step(dec(mod, raw))
                self.assertEqual(m.zmm[2], model(SRC, OLD, 65535, 0, 0x04, mxcsr_rc=1))
                raw = list(BASE); raw[6] = 0x00
                m = machine(mod, k={2: 65535}, zmm={2: pack(OLD), 18: pack(SRC)})
                m.mxcsr = 1 << 13
                m.step(dec(mod, raw))
                self.assertEqual(m.zmm[2], model(SRC, OLD, 65535, 0, 0x00))
    def test_anchors(self):
        for mod in MODULES:
            l = lanes(mod, 0x00)
            self.assertEqual(l[0], 0x40000000)  # 1.5 nearest-even M=0 -> 2
            self.assertEqual(l[1], 0x40000000)  # 2.5 tie -> 2
            self.assertEqual(l[2], 0xC0000000)  # -1.5 tie -> -2
            self.assertEqual(l[3], 0xC0000000)  # -2.5 tie -> -2
            self.assertEqual(l[4], 0)  # 0.4 -> +0
            self.assertEqual(l[5], 0x80000000)  # -0.4 -> -0
            self.assertEqual(l[6], 0)  # +0
            self.assertEqual(l[7], 0x80000000)  # -0
            self.assertEqual(l[8], 0x7F800000)  # +Inf
            self.assertEqual(l[9], 0xFF800000)  # -Inf
            self.assertEqual(l[10], 0x7FC00001)  # QNaN payload kept
            self.assertEqual(l[11], 0x7FC00001)  # SNaN quieted
            self.assertEqual(l[12], 0)  # denormal -> +0
            self.assertEqual(l[13], 0x80000000)  # -denormal -> -0
            self.assertEqual(l[14], 0x42C80000)  # 100.25 -> 100
            self.assertEqual(l[15], 0)  # 0.15625 -> 0
            l = lanes(mod, 0x01)
            self.assertEqual((l[0], l[1], l[2], l[3], l[4], l[5], l[12], l[13]), (0x3F800000, 0x40000000, 0xC0000000, 0xC0400000, 0, 0xBF800000, 0, 0xBF800000))  # floor
            l = lanes(mod, 0x02)
            self.assertEqual((l[0], l[2], l[4], l[5], l[12], l[13]), (0x40000000, 0xBF800000, 0x3F800000, 0x80000000, 0x3F800000, 0x80000000))  # ceil
            l = lanes(mod, 0x03)
            self.assertEqual((l[0], l[2], l[4], l[5], l[12], l[13]), (0x3F800000, 0xBF800000, 0, 0x80000000, 0, 0x80000000))  # trunc
            l = lanes(mod, 0x10)
            self.assertEqual((l[0], l[4], l[5], l[14], l[15]), (0x3FC00000, 0x3F000000, 0xBF000000, 0x42C80000, 0))  # M=1: 1.5 kept, 0.4->0.5, 100.25 tie->100
            l = lanes(mod, 0x20)
            self.assertEqual((l[14], l[15], l[4]), (0x42C88000, 0x3E800000, 0x3F000000))  # M=2: 100.25 kept, 0.15625->0.25, 0.4->0.5
            l = lanes(mod, 0xF2)
            self.assertEqual((l[12], l[13]), (0x38000000, 0x80000000))  # M=15 ceil: denormal->2^-15, -denormal->-0
            l = lanes(mod, 0xF1)
            self.assertEqual((l[12], l[13]), (0, 0xB8000000))  # M=15 floor: denormal->+0, -denormal->-2^-15
            tie = [0x3FA00000, 0x3FE00000, 0xBFA00000, 0xBFE00000] + SRC[4:]
            l = lanes(mod, 0x10, src=tie)
            self.assertEqual(l[:4], [0x3F800000, 0x40000000, 0xBF800000, 0xC0000000])  # M=1 ties: 1.25->1, 1.75->2, -1.25->-1, -1.75->-2
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, BASE)); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, BASEZ)); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, BASE))
            self.assertEqual((m.zmm[2] >> 480) & ((1 << 32) - 1), 0)
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
