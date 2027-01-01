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
S1 = [4294971590967294, 9223372030412324865, 18446743893320925226, 13835058056355905536, 16045690981097406464, 16045690981097406465, 16045690981097406466, 16045690981097406467]
S2 = [4294967296, 9223372036854775807, 530242873371656192, 72057601640208207, 16045690981097406464, 16045690981097406465, 16045690981097406466, 16045690981097406467]
OLD = [11935946387415367680, 12008286560253444353, 12080626733091521026, 12152966905929597699, 12225307078767674372, 12297647251605751045, 12369987424443827718, 12442327597281904391]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            d = (s2[lane // 2] >> (32 * (lane % 2))) & 0xFFFFFFFF
            if d >= 0x80000000: d -= 0x100000000
            out.append(struct.unpack('<Q', struct.pack('<d', float(d)))[0])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 126, 74, 230, 204], 17, ('x', 4), 2, 6), ([98, 225, 126, 202, 230, 204], 17, ('x', 4), 10, 6), ([98, 33, 126, 207, 230, 252], 31, ('x', 20), 15, 6), ([98, 225, 126, 73, 230, 192], 16, ('x', 0), 1, 6), ([98, 129, 126, 74, 230, 207], 17, ('x', 31), 2, 6), ([98, 33, 126, 75, 230, 192], 24, ('x', 16), 3, 6), ([98, 65, 126, 205, 230, 201], 25, ('x', 9), 13, 6), ([98, 161, 126, 78, 230, 225], 20, ('x', 17), 6, 6), ([98, 161, 126, 74, 230, 201], 17, ('x', 17), 2, 6), ([98, 1, 126, 76, 230, 244], 30, ('x', 28), 4, 6)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vcvtdq2pd", ("x", a), b, 64, cc, size))
                base = [98, 225, 126, 74, 230, 204]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (2, 118), (2, 62), (2, 6), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 231), (4, 229), (4, 18), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 126, 74, 230, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 126, 202, 230, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb5}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 126, 74, 230, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb5, 0))
                m = machine(mod, k={5: 0xc3}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 126, 205, 230, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc3, 1))
                m = machine(mod, k={7: 0xf0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 126, 207, 230, 252]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0, 1))
if __name__ == "__main__": unittest.main()
