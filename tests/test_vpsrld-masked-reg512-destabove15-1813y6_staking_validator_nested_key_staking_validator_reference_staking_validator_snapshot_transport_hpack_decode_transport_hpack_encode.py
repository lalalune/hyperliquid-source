import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]
MN = "vpsrld"; OPC = 210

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

def enc(d, s, c, k, z):
    p0 = (0 if d & 8 else 0x80) | (0 if c & 16 else 0x40) | (0 if c & 8 else 0x20) | 1
    return [0x62, p0, ((~s & 15) << 3) | 5, (z << 7) | 0x40 | (0 if s & 16 else 8) | k, OPC, 0xC0 | ((d & 7) << 3) | (c & 7)]

S1 = [0, 1, 0x80000000, 0xFFFFFFFF, 0x12345678, 0xDEADBEEF, 0x0000FFFF, 0xFFFF0000, 2, 0x40000000, 0x7FFFFFFF, 0xAAAAAAAA, 0x55555555, 0x80000001, 0x01020304, 0xF0F0F0F0]
OLD = [0x11111111 * (i + 1) & 0xFFFFFFFF for i in range(16)]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def model(s1, count, old, mask, z):
    count &= (1 << 64) - 1
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            v = s1[lane] & 0xFFFFFFFF
            if count >= 32: v = 0
            elif MN == "vpsrld": v >>= count
            else: v = (v << count) & 0xFFFFFFFF
            out.append(v)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)

class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 85, 74, 210, 204], 17, 4, 82), ([98, 225, 85, 202, 210, 204], 17, 4, 90), ([98, 33, 93, 199, 210, 252], 31, 20, 335), ([98, 225, 125, 73, 210, 192], 16, 0, 1), ([98, 129, 85, 74, 210, 207], 17, 31, 82), ([98, 33, 125, 67, 210, 192], 24, 16, 259), ([98, 65, 53, 205, 210, 201], 25, 9, 157), ([98, 161, 117, 70, 210, 225], 20, 17, 278), ([98, 1, 29, 68, 210, 244], 30, 28, 452), ([98, 193, 5, 195, 210, 208], 18, 8, 507)]
                for raw, a, b, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), (MN, ("x", a), ("x", b), 64, cc, 6))
                base = enc(17, 5, 4, 2, 0)
                bad = []
                for idx, val in [(1, base[1] | 0x10), (1, base[1] & ~3), (1, (base[1] & ~3) | 2), (1, (base[1] & ~3) | 3), (1, base[1] | 8), (1, base[1] | 4), (2, base[2] | 0x80), (2, (base[2] & ~3) | 0), (2, (base[2] & ~3) | 2), (2, (base[2] & ~3) | 3), (2, base[2] & ~4), (3, base[3] & ~0x60), (3, (base[3] & ~0x60) | 0x20), (3, (base[3] & ~0x60) | 0x60), (3, base[3] | 0x10), (3, base[3] & ~7), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for count in [0, 1, 7, 31, 32, 33, 63, 64, (1 << 64) - 1, (1 << 63) | 5]:
                    for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x0FF0]:
                        for z in [0, 1]:
                            m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: count})
                            m.step(dec(mod, enc(17, 5, 4, 2, z)))
                            exp = model(S1, count, OLD, mask, z)
                            self.assertEqual(m.zmm[17], exp, (count, hex(mask), z))
                            self.assertEqual(m.xmm[17], exp & ((1 << 128) - 1))
                # count reg above 15, dest 31, src1 above 15
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 20: pack(S1), 20 + 0: pack(S1)})
                m.zmm[20] = pack(S1); m.xmm[20] = 3
                # count comes from low 64 of xmm20 (=3) while data is zmm20 upper lanes intact
                m.step(dec(mod, enc(31, 20, 20, 7, 1)))
                s1mod = list(S1); s1mod[0] = 3; s1mod[1] = 0; s1mod[2] = 0; s1mod[3] = 0
                self.assertEqual(m.zmm[31], model(s1mod, 3, OLD, 0xF0F0, 1))
                # aliasing dest == src1 == count reg
                m = machine(mod, k={2: 0xB0B0}, zmm={17: pack(S1)})
                cnt = pack(S1) & ((1 << 64) - 1)
                m.step(dec(mod, enc(17, 17, 17, 2, 0)))
                self.assertEqual(m.zmm[17], model(S1, cnt, S1, 0xB0B0, 0))
                # aliasing dest == src1, count elsewhere
                m = machine(mod, k={1: 0xFFFF}, zmm={16: pack(S1), 0: 31})
                m.step(dec(mod, enc(16, 16, 0, 1, 0)))
                self.assertEqual(m.zmm[16], model(S1, 31, S1, 0xFFFF, 0))
if __name__ == "__main__": unittest.main()
