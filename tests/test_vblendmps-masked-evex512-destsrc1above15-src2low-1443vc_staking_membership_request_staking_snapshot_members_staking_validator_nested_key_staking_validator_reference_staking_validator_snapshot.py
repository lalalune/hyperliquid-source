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
def pack_d(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def model(src1, src2, mask, zeroing):
    out = []
    for i in range(16):
        if (mask >> i) & 1: out.append(src2[i])
        elif zeroing: out.append(0)
        else: out.append(src1[i])
    return pack_d(out)
S1 = [0x10000000 + i for i in range(16)]
S2 = [0x20000000 + 0x11 * i for i in range(16)]
S1B = [0x7F800000, 0xFF800000, 0, 0x80000000] + [0x3F800000 + i for i in range(12)]
S2B = [0xFFFFFFFF, 0x00000001, 0x7FC00000, 0xFFC00000] + [0xBF800000 - i for i in range(12)]
class DestSrc1Above15Src2LowMasked512(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,109,66,101,204],17,4,82),([98,226,109,194,101,204],17,4,338),([98,66,13,199,101,255],31,15,510),([98,226,125,65,101,192],16,0,48),([98,66,53,67,101,192],24,8,121),([98,194,5,198,101,225],20,9,479),([98,66,117,69,101,236],29,12,177),([98,226,101,68,101,213],18,5,147),([98,66,37,194,101,210],26,10,347),([98,226,77,71,101,251],23,3,246),([98,66,21,193,101,230],28,14,317),([98,226,93,67,101,239],21,7,116)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vblendmps", ("x", a), ("x", b), 4, cc, 6))
                base = [98,226,109,66,101,204]
                bad = []
                for idx, val in [(1,162),(1,242),(1,230),(1,225),(1,227),(2,237),(2,105),(2,108),(2,110),(2,111),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,100),(4,102),(5,140),(5,76),(5,12)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x1234, 0x8001, 0x00FF]:
                    for zeroing, raw in [(0,[98,226,109,66,101,204]),(1,[98,226,109,194,101,204])]:
                        m = machine(mod, k={2: mask}, zmm={18: pack_d(S1), 4: pack_d(S2), 17: pack_d([0xDEADBEEF]*16)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, mask, zeroing), (mask, zeroing))
                        self.assertEqual(m.xmm[17], m.zmm[17] & ((1 << 128) - 1))
                m = machine(mod, k={7: 0x0F0F}, zmm={30: pack_d(S1B), 15: pack_d(S2B)})
                m.step(dec(mod, [98,66,13,199,101,255])); self.assertEqual(m.zmm[31], model(S1B, S2B, 0x0F0F, 1))
                m = machine(mod, k={1: 0xAAAA}, zmm={16: pack_d(S1), 0: pack_d(S2)})
                m.step(dec(mod, [98,226,125,65,101,192])); self.assertEqual(m.zmm[16], model(S1, S2, 0xAAAA, 0))
                m = machine(mod, k={3: 0x3333}, zmm={25: pack_d(S1B), 8: pack_d(S2B)})
                m.step(dec(mod, [98,66,53,67,101,192])); self.assertEqual(m.zmm[24], model(S1B, S2B, 0x3333, 0))
                m = machine(mod, k={6: 0xC003}, zmm={31: pack_d(S1), 9: pack_d(S2)})
                m.step(dec(mod, [98,194,5,198,101,225])); self.assertEqual(m.zmm[20], model(S1, S2, 0xC003, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={18: pack_d(S1), 4: pack_d(S2)})
            m.step(dec(mod, [98,226,109,66,101,204])); self.assertEqual(m.zmm[17], pack_d(S1))
            m = machine(mod, k={2: 0}, zmm={18: pack_d(S1), 4: pack_d(S2)})
            m.step(dec(mod, [98,226,109,194,101,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 0xFFFF}, zmm={18: pack_d(S1), 4: pack_d(S2)})
            m.step(dec(mod, [98,226,109,194,101,204])); self.assertEqual(m.zmm[17], pack_d(S2))
            m = machine(mod, k={2: 0x8001}, zmm={18: pack_d(S1), 4: pack_d(S2)})
            m.step(dec(mod, [98,226,109,66,101,204]))
            exp = list(S1); exp[0] = S2[0]; exp[15] = S2[15]
            self.assertEqual(m.zmm[17], pack_d(exp))
            m = machine(mod, k={2: 0b0101}, zmm={18: pack_d(S1B), 4: pack_d(S2B)})
            m.step(dec(mod, [98,226,109,194,101,204]))
            self.assertEqual(m.zmm[17] & ((1 << 128) - 1), pack_d([S2B[0], 0, S2B[2], 0]))
if __name__ == "__main__": unittest.main()
