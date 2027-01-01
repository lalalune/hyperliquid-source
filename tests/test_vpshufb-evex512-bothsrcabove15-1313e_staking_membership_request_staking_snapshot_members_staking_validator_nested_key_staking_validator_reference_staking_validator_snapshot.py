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
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
S1 = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223]
S2 = [0, 15, 16, 128, 255, 143, 127, 1, 14, 32, 144, 5, 15, 240, 8, 3, 0, 15, 16, 128, 255, 143, 127, 1, 14, 32, 144, 5, 15, 240, 8, 3, 0, 15, 16, 128, 255, 143, 127, 1, 14, 32, 144, 5, 15, 240, 8, 3, 0, 15, 16, 128, 255, 143, 127, 1, 14, 32, 144, 5, 15, 240, 8, 3]
OLD = [80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            idx = s2[lane]
            out.append(0 if idx & 0x80 else s1[(lane // 16) * 16 + (idx & 15)])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedEvex512BothSrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 67, 0, 210], 2, ('x', 18), 275, 6), ([98, 178, 117, 195, 0, 210], 2, ('x', 18), 283, 6), ([98, 50, 5, 199, 0, 248], 15, ('x', 16), 511, 6), ([98, 146, 125, 65, 0, 199], 0, ('x', 31), 257, 6), ([98, 50, 53, 197, 0, 204], 9, ('x', 20), 413, 6), ([98, 146, 93, 70, 0, 229], 4, ('x', 29), 326, 6), ([98, 50, 13, 196, 0, 221], 11, ('x', 21), 492, 6), ([98, 178, 29, 66, 0, 251], 7, ('x', 19), 450, 6), ([98, 50, 101, 71, 0, 238], 13, ('x', 22), 311, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufb", ("x", a), b, 64, cc, size))
                base = [98, 178, 117, 67, 0, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 3), (3, 35), (3, 99), (3, 83), (3, 75), (3, 64), (4, 1), (4, 11), (4, 255), (4, 254), (5, 18), (5, 82), (5, 146)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 1148435428713435120, 36893488147419103231, 4722366482869645213695]:
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 117, 67, 0, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 117, 195, 0, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 1), hex(mask))
                # dest15/src31/src16 zeroing, k7
                m = machine(mod, k={7: 0xf0f0f0f0f0f0f0f0}, zmm={15: pack(OLD), 31: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98, 50, 5, 199, 0, 248]))
                self.assertEqual(m.zmm[15], model(S1, S2, OLD, 0xf0f0f0f0f0f0f0f0, 1))
                # dest0/src16/src31 merging, k1
                m = machine(mod, k={1: 0xc0c0c0c0c0c0c0c0}, zmm={0: pack(OLD), 16: pack(S1), 31: pack(S2)})
                m.step(dec(mod, [98, 146, 125, 65, 0, 199]))
                self.assertEqual(m.zmm[0], model(S1, S2, OLD, 0xc0c0c0c0c0c0c0c0, 0))
                # dest9/src25/src20 zeroing, k5
                m = machine(mod, k={5: 0xb0b0b0b0b0b0b0b0}, zmm={9: pack(OLD), 25: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 50, 53, 197, 0, 204]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0xb0b0b0b0b0b0b0b0, 1))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 64) - 1
            # identity indices in every 128-bit lane, full mask
            ident = [i % 16 for i in range(64)]
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(ident)})
            m.step(dec(mod, [98, 178, 117, 67, 0, 210]))
            self.assertEqual(m.zmm[2], pack(S1))
            # all index high bits set: every result byte zero
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack(S1), 18: pack([0x80] * 64)})
            m.step(dec(mod, [98, 178, 117, 67, 0, 210]))
            self.assertEqual(m.zmm[2], 0)
            # index 15 picks lane byte 15, never the next lane
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack(S1), 18: pack([15] * 64)})
            m.step(dec(mod, [98, 178, 117, 67, 0, 210]))
            self.assertEqual(m.zmm[2], pack([S1[(i // 16) * 16 + 15] for i in range(64)]))
            # zero mask merging keeps old dest, zeroing clears it
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 117, 67, 0, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 117, 195, 0, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
