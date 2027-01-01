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
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [4607182418800017409, 13830554455654793218, 4611686018427387907, 13835058055282163716, 4602678819172646917, 13826050856027422726, 4616189618054758407, 13839561654909534216]
S2 = [4620693217682128913, 13844065254536904722, 4598175219545276435, 13821547256400052244, 4625196817309499413, 13848568854164275222, 4593671619917905943, 13817043656772681752]
OLD = [4629700416936869921, 13853072453791645730, 4589168020290535459, 13812540057145311268, 4634204016564240421, 13857576053419016230, 4584664420663164967, 13808036457517940776]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(s2[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 253, 74, 40, 204], 17, ('x', 4), 2, 6), ([98, 225, 253, 202, 40, 204], 17, ('x', 4), 10, 6), ([98, 33, 253, 207, 40, 252], 31, ('x', 20), 15, 6), ([98, 225, 253, 73, 40, 192], 16, ('x', 0), 1, 6), ([98, 129, 253, 74, 40, 207], 17, ('x', 31), 2, 6), ([98, 33, 253, 75, 40, 192], 24, ('x', 16), 3, 6), ([98, 65, 253, 205, 40, 201], 25, ('x', 9), 13, 6), ([98, 161, 253, 78, 40, 225], 20, ('x', 17), 6, 6), ([98, 161, 253, 74, 40, 201], 17, ('x', 17), 2, 6), ([98, 1, 253, 76, 40, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmovapd", ("x", a), b, 64, cc, size))
                base = [98, 225, 253, 74, 40, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 125), (2, 249), (2, 252), (2, 254), (2, 255), (2, 245), (2, 189), (2, 133), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 41), (4, 16), (4, 43), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 253, 74, 40, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 253, 202, 40, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 253, 74, 40, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0, 0))
                m = machine(mod, k={5: 0xc0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 253, 205, 40, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0, 1))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 253, 207, 40, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0, 1))
if __name__ == "__main__": unittest.main()
