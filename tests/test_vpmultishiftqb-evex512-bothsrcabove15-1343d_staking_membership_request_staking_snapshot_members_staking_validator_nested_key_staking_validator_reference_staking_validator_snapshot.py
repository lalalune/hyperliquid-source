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
S1 = [0, 1, 7, 8, 15, 16, 31, 32, 56, 63, 64, 65, 127, 128, 255, 9, 0, 1, 7, 8, 15, 16, 31, 32, 56, 63, 64, 65, 127, 128, 255, 9, 0, 1, 7, 8, 15, 16, 31, 32, 56, 63, 64, 65, 127, 128, 255, 9, 0, 1, 7, 8, 15, 16, 31, 32, 56, 63, 64, 65, 127, 128, 255, 9]
S2 = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223]
OLD = [80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            q = pack(s2[(lane // 8) * 8:(lane // 8) * 8 + 8])
            sh = s1[lane] & 0x3F
            out.append(((q >> sh) | (q << ((64 - sh) & 63))) & 0xFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedEvex512BothSrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 67, 131, 210], 2, ('x', 18), 275, 6), ([98, 178, 245, 195, 131, 210], 2, ('x', 18), 283, 6), ([98, 50, 133, 199, 131, 248], 15, ('x', 16), 511, 6), ([98, 146, 253, 65, 131, 199], 0, ('x', 31), 257, 6), ([98, 50, 181, 197, 131, 204], 9, ('x', 20), 413, 6), ([98, 146, 221, 70, 131, 229], 4, ('x', 29), 326, 6), ([98, 50, 141, 196, 131, 221], 11, ('x', 21), 492, 6), ([98, 178, 157, 66, 131, 251], 7, ('x', 19), 450, 6), ([98, 50, 229, 71, 131, 238], 13, ('x', 22), 311, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmultishiftqb", ("x", a), b, 64, cc, size))
                base = [98, 178, 245, 67, 131, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 3), (3, 35), (3, 99), (3, 83), (3, 75), (3, 64), (4, 130), (4, 132), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 1148435428713435120, 36893488147419103231, 4722366482869645213695]:
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 245, 67, 131, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 245, 195, 131, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 1), hex(mask))
                # dest15/src31/src16 zeroing, k7
                m = machine(mod, k={7: 0xf0f0f0f0f0f0f0f0}, zmm={15: pack(OLD), 31: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98, 50, 133, 199, 131, 248]))
                self.assertEqual(m.zmm[15], model(S1, S2, OLD, 0xf0f0f0f0f0f0f0f0, 1))
                # dest0/src16/src31 merging, k1
                m = machine(mod, k={1: 0xc0c0c0c0c0c0c0c0}, zmm={0: pack(OLD), 16: pack(S1), 31: pack(S2)})
                m.step(dec(mod, [98, 146, 253, 65, 131, 199]))
                self.assertEqual(m.zmm[0], model(S1, S2, OLD, 0xc0c0c0c0c0c0c0c0, 0))
                # dest9/src25/src20 zeroing, k5
                m = machine(mod, k={5: 0xb0b0b0b0b0b0b0b0}, zmm={9: pack(OLD), 25: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 50, 181, 197, 131, 204]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0xb0b0b0b0b0b0b0b0, 1))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 64) - 1
            # shift 0 in every control byte: low byte of each data qword repeated
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([0] * 64), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 67, 131, 210]))
            self.assertEqual(m.zmm[2], pack([S2[(i // 8) * 8] for i in range(64)]))
            # shift 8: byte 1 of each data qword; shift 56: byte 7
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([8] * 64), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 67, 131, 210]))
            self.assertEqual(m.zmm[2], pack([S2[(i // 8) * 8 + 1] for i in range(64)]))
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([56] * 64), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 67, 131, 210]))
            self.assertEqual(m.zmm[2], pack([S2[(i // 8) * 8 + 7] for i in range(64)]))
            # counts wrap modulo 64: 64 acts as 0, 255 acts as 63
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([64] * 64), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 67, 131, 210]))
            self.assertEqual(m.zmm[2], pack([S2[(i // 8) * 8] for i in range(64)]))
            m = machine(mod, k={3: full}, zmm={2: pack(OLD), 17: pack([255] * 64), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 67, 131, 210]))
            self.assertEqual(m.zmm[2], model([255] * 64, S2, OLD, full, 0))
            # zero mask merging keeps old dest, zeroing clears it
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 67, 131, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 195, 131, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
