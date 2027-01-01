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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SBOX = [99, 124, 119, 123, 242, 107, 111, 197, 48, 1, 103, 43, 254, 215, 171, 118, 202, 130, 201, 125, 250, 89, 71, 240, 173, 212, 162, 175, 156, 164, 114, 192, 183, 253, 147, 38, 54, 63, 247, 204, 52, 165, 229, 241, 113, 216, 49, 21, 4, 199, 35, 195, 24, 150, 5, 154, 7, 18, 128, 226, 235, 39, 178, 117, 9, 131, 44, 26, 27, 110, 90, 160, 82, 59, 214, 179, 41, 227, 47, 132, 83, 209, 0, 237, 32, 252, 177, 91, 106, 203, 190, 57, 74, 76, 88, 207, 208, 239, 170, 251, 67, 77, 51, 133, 69, 249, 2, 127, 80, 60, 159, 168, 81, 163, 64, 143, 146, 157, 56, 245, 188, 182, 218, 33, 16, 255, 243, 210, 205, 12, 19, 236, 95, 151, 68, 23, 196, 167, 126, 61, 100, 93, 25, 115, 96, 129, 79, 220, 34, 42, 144, 136, 70, 238, 184, 20, 222, 94, 11, 219, 224, 50, 58, 10, 73, 6, 36, 92, 194, 211, 172, 98, 145, 149, 228, 121, 231, 200, 55, 109, 141, 213, 78, 169, 108, 86, 244, 234, 101, 122, 174, 8, 186, 120, 37, 46, 28, 166, 180, 198, 232, 221, 116, 31, 75, 189, 139, 138, 112, 62, 181, 102, 72, 3, 246, 14, 97, 53, 87, 185, 134, 193, 29, 158, 225, 248, 152, 17, 105, 217, 142, 148, 155, 30, 135, 233, 206, 85, 40, 223, 140, 161, 137, 13, 191, 230, 66, 104, 65, 153, 45, 15, 176, 84, 187, 22]
S1 = [50462976, 67305985, 84148994, 100992003, 117835012, 134678021, 151521030, 168364039, 185207048, 202050057, 218893066, 235736075, 252579084, 269422093, 286265102, 303108111]; S2 = [2695938256, 2712781265, 2729624274, 2746467283, 2763310292, 2780153301, 2796996310, 2813839319, 2830682328, 2847525337, 2864368346, 2881211355, 2898054364, 2914897373, 2931740382, 2948583391]; OLD = [286331153, 303174162, 320017171, 336860180, 353703189, 370546198, 387389207, 404232216, 421075225, 437918234, 454761243, 471604252, 488447261, 505290270, 522133279, 538976288]
def enclast128(a, b):
    # FIPS-197 final round: SubBytes + ShiftRows, xor
    # round key; no MixColumns. Byte idx = row + 4*col.
    ab = a.to_bytes(16, "little"); bb = b.to_bytes(16, "little")
    out = bytearray(16)
    for col in range(4):
        for r in range(4):
            idx = r + 4 * col
            out[idx] = SBOX[ab[r + 4 * ((col + r) % 4)]] ^ bb[idx]
    return int.from_bytes(out, "little")
def model(s1, s2, old, mask, z):
    full = 0
    for chunk in range(4):
        full |= enclast128((pack(s1) >> (128*chunk)) & ((1<<128)-1), (pack(s2) >> (128*chunk)) & ((1<<128)-1)) << (128*chunk)
    out = 0
    for lane in range(16):
        if mask >> lane & 1: v = (full >> (32*lane)) & 0xFFFFFFFF
        elif z: v = 0
        else: v = old[lane]
        out |= v << (32*lane)
    return out
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 226, 85, 74, 221, 204], 17, 4, 82), ([98, 226, 85, 202, 221, 204], 17, 4, 90), ([98, 2, 93, 199, 221, 255], 31, 31, 335), ([98, 226, 125, 73, 221, 192], 16, 0, 1), ([98, 130, 85, 74, 221, 207], 17, 31, 82), ([98, 34, 77, 75, 221, 192], 24, 16, 99), ([98, 66, 53, 205, 221, 201], 25, 9, 157), ([98, 162, 117, 70, 221, 225], 20, 17, 278), ([98, 162, 117, 66, 221, 201], 17, 17, 274), ([98, 2, 29, 196, 221, 244], 30, 28, 460)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vaesenclast", ("x", a), ("x", b), 64, cc, 6))
                base = [98, 226, 85, 74, 221, 204]; bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (1, 230), (1, 234), (2, 213), (2, 81), (2, 84), (2, 86), (2, 87), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 220), (4, 219), (4, 222), (4, 0), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    x = list(base); x[idx] = val; bad.append(x)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x3C3C, 0x1FFFF, 0xFFFFFF]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 85, 74, 221, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 85, 202, 221, 204]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xB0B0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 162, 117, 66, 221, 201]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0, 0))
                m = machine(mod, k={5: 0xC0C0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 66, 53, 205, 221, 201]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0C0, 1))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 20: pack(S1)})
                m.step(dec(mod, [98, 2, 93, 199, 221, 255]))
                self.assertEqual(m.zmm[31], model(S1, OLD, OLD, 0xF0F0, 1))
    def test_anchors(self):
        # FIPS-197 S-box anchors sbox[0]=0x63, sbox[0x53]=0xed
        # and ShiftRows: row r byte at col c comes from col
        # (c+r)%4. src1 chunk bytes 0..15, key 0.
        for mod in MODULES:
            s1 = sum(i << (8*i) for i in range(16))
            m = machine(mod, k={2: 0xF}, zmm={17: 0, 5: s1, 4: 0})
            m.step(dec(mod, [98, 226, 85, 74, 221, 204]))
            want = enclast128(s1, 0)
            self.assertEqual(m.zmm[17] & ((1<<128)-1), want)
            self.assertEqual(want & 0xFF, 0x63)
            self.assertEqual((want >> 8) & 0xFF, SBOX[5])
            self.assertEqual((want >> 16) & 0xFF, SBOX[10])
            self.assertEqual((want >> 24) & 0xFF, SBOX[15])
            s1b = 0x53
            m = machine(mod, k={2: 0x1}, zmm={17: 0, 5: s1b, 4: 0})
            m.step(dec(mod, [98, 226, 85, 74, 221, 204]))
            self.assertEqual(m.zmm[17] & 0xFF, 0xED)
if __name__ == "__main__": unittest.main()
