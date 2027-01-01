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
BITS = 16; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S2 = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967, 40968, 40969, 40970, 40971, 40972, 40973, 40974, 40975]
S3 = [45056, 45057, 45058, 45059, 45060, 45061, 45062, 45063, 45064, 45065, 45066, 45067, 45068, 45069, 45070, 45071]
OLD = [0, 16, 31, 15, 65504, 17, 30, 65535, 1, 18, 29, 14, 65521, 19, 28, 8]
def model(s2, s3, old, mask, z):
    table = list(s2) + list(s3)
    out = []
    for lane in range(LANES):
        if mask >> lane & 1: out.append(table[old[lane] & 31])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 34, 117, 210], 2, ('x', 18), 69634, 6), ([98, 178, 245, 162, 117, 210], 2, ('x', 18), 69642, 6), ([98, 50, 133, 167, 117, 248], 15, ('x', 16), 126991, 6), ([98, 146, 253, 33, 117, 199], 0, ('x', 31), 65537, 6), ([98, 50, 181, 35, 117, 204], 9, ('x', 20), 102403, 6), ([98, 18, 221, 165, 117, 197], 8, ('x', 29), 81933, 6), ([98, 178, 157, 38, 117, 251], 7, ('x', 19), 114694, 6), ([98, 178, 141, 36, 117, 221], 3, ('x', 21), 122884, 6), ([98, 50, 229, 34, 117, 230], 12, ('x', 22), 77826, 6), ([98, 178, 245, 33, 117, 201], 1, ('x', 17), 69633, 6), ([98, 178, 253, 33, 117, 232], 5, ('x', 16), 65537, 6), ([98, 18, 133, 39, 117, 215], 10, ('x', 31), 126983, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2w", ("x", a), b, 32, cc, size))
                base = [98, 178, 245, 34, 117, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 118), (4, 116), (4, 138), (4, 0), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 65280, 255, 131071, 131071]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S2), 18: pack(S3)})
                    m.step(dec(mod, [98, 178, 245, 34, 117, 210]))
                    self.assertEqual(m.zmm[2], model(S2, S3, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S2, S3, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S2), 18: pack(S3)})
                    m.step(dec(mod, [98, 178, 245, 162, 117, 210]))
                    self.assertEqual(m.zmm[2], model(S2, S3, OLD, mask, 1), hex(mask))
                # every index 0..31, reversed tables, high index bits ignored
                for off in (0, 16):
                    idx = [off + i | 0xA000 for i in range(16)]
                    m = machine(mod, k={2: 0xFF}, zmm={2: pack(idx), 17: pack(S3), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 245, 34, 117, 210]))
                    self.assertEqual(m.zmm[2], model(S3, S2, idx, 0xFF, 0))
                m = machine(mod, k={7: 0xA}, zmm={15: pack(OLD), 31: pack(S2), 16: pack(S3)})
                m.step(dec(mod, [98, 50, 133, 167, 117, 248]))
                self.assertEqual(m.zmm[15], model(S2, S3, OLD, 0xA, 1))
                m = machine(mod, k={1: 0xC}, zmm={0: pack(OLD), 16: pack(S2), 31: pack(S3)})
                m.step(dec(mod, [98, 146, 253, 33, 117, 199]))
                self.assertEqual(m.zmm[0], model(S2, S3, OLD, 0xC, 0))
                m = machine(mod, k={3: 0xA}, zmm={9: pack(OLD), 25: pack(S2), 20: pack(S3)})
                m.step(dec(mod, [98, 50, 181, 35, 117, 204]))
                self.assertEqual(m.zmm[9], model(S2, S3, OLD, 0xA, 0))
                m = machine(mod, k={1: 0xB}, zmm={1: pack(OLD), 17: pack(S2)})
                m.step(dec(mod, [98, 178, 245, 33, 117, 201]))
                self.assertEqual(m.zmm[1], model(S2, S2, OLD, 0xB, 0))
    def test_anchors(self):
        for mod in MODULES:
            # indices 0..15 pick first table in order, 16..31 second table
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(list(range(16))), 17: pack(S2), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 245, 34, 117, 210]))
            self.assertEqual(m.zmm[2], pack(S2))
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(list(range(16, 32))), 17: pack(S2), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 245, 34, 117, 210]))
            self.assertEqual(m.zmm[2], pack(S3))
            # merging keeps index words in clear lanes; zeroing clears them, upper bits zeroed
            m = machine(mod, k={2: 0x1}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(S2), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 245, 34, 117, 210]))
            self.assertEqual(m.zmm[2], pack([S2[0]] + OLD[1:]))
            m = machine(mod, k={2: 0x1}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(S2), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 245, 162, 117, 210]))
            self.assertEqual(m.zmm[2], pack([S2[0]] + [0] * 15))
if __name__ == "__main__": unittest.main()
