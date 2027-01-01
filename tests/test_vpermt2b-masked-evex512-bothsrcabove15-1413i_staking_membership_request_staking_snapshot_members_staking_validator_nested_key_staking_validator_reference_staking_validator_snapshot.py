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
OLD = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63]
TB = [255, 254, 253, 252, 251, 250, 249, 248, 247, 246, 245, 244, 243, 242, 241, 240, 239, 238, 237, 236, 235, 234, 233, 232, 231, 230, 229, 228, 227, 226, 225, 224, 223, 222, 221, 220, 219, 218, 217, 216, 215, 214, 213, 212, 211, 210, 209, 208, 207, 206, 205, 204, 203, 202, 201, 200, 199, 198, 197, 196, 195, 194, 193, 192]
IDX = [0, 1, 63, 64, 65, 127, 128, 255, 32, 96, 17, 80, 47, 111, 200, 7, 0, 1, 63, 64, 65, 127, 128, 255, 32, 96, 17, 80, 47, 111, 200, 7, 0, 1, 63, 64, 65, 127, 128, 255, 32, 96, 17, 80, 47, 111, 200, 7, 0, 1, 63, 64, 65, 127, 128, 255, 32, 96, 17, 80, 47, 111, 200, 7]
def model(idx, tb, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            sel = idx[lane] & 0x7F
            out.append(old[sel] if sel < 64 else tb[sel - 64])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 125, 210], 2, ('x', 18), 69634, 6), ([98, 178, 117, 194, 125, 210], 2, ('x', 18), 69642, 6), ([98, 50, 5, 199, 125, 248], 15, ('x', 16), 126991, 6), ([98, 146, 125, 65, 125, 199], 0, ('x', 31), 65537, 6), ([98, 50, 53, 67, 125, 204], 9, ('x', 20), 102403, 6), ([98, 18, 93, 197, 125, 197], 8, ('x', 29), 81933, 6), ([98, 178, 29, 70, 125, 251], 7, ('x', 19), 114694, 6), ([98, 178, 13, 68, 125, 221], 3, ('x', 21), 122884, 6), ([98, 50, 101, 66, 125, 230], 12, ('x', 22), 77826, 6), ([98, 178, 117, 65, 125, 201], 1, ('x', 17), 69633, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2b", ("x", a), b, 8, cc, size))
                base = [98, 178, 117, 66, 125, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 124), (4, 126), (4, 117), (4, 0), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    # other vpermt2b forms may decode some variants; only assert not our exact form
                    try:
                        r = dec(mod, raw)
                    except Exception:
                        continue
                    self.assertFalse(r.op == "vpermt2b" and r.width == 8 and r.cc == 69634 and r.a == ("x", 2) and r.b == ("x", 18) and r.size == 6, (raw, r))
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 281470681808895, 36893488147419103231, 36893488147419103231]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(IDX), 18: pack(TB)})
                    m.step(dec(mod, [98, 178, 117, 66, 125, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, TB, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, TB, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(IDX), 18: pack(TB)})
                    m.step(dec(mod, [98, 178, 117, 194, 125, 210]))
                    self.assertEqual(m.zmm[2], model(IDX, TB, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF0F0F0F0F0F0F0F0}, zmm={15: pack(OLD), 31: pack(IDX), 16: pack(TB)})
                m.step(dec(mod, [98, 50, 5, 199, 125, 248]))
                self.assertEqual(m.zmm[15], model(IDX, TB, OLD, 0xF0F0F0F0F0F0F0F0, 1))
                m = machine(mod, k={1: 0x0F0F0F0F0F0F0F0F}, zmm={0: pack(OLD), 16: pack(IDX), 31: pack(TB)})
                m.step(dec(mod, [98, 146, 125, 65, 125, 199]))
                self.assertEqual(m.zmm[0], model(IDX, TB, OLD, 0x0F0F0F0F0F0F0F0F, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 25: pack(IDX), 20: pack(TB)})
                m.step(dec(mod, [98, 50, 53, 67, 125, 204]))
                self.assertEqual(m.zmm[9], model(IDX, TB, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                # index aliases table B (zmm17 both)
                m = machine(mod, k={1: (1 << 64) - 1}, zmm={1: pack(OLD), 17: pack(IDX)})
                m.step(dec(mod, [98, 178, 117, 65, 125, 201]))
                self.assertEqual(m.zmm[1], model(IDX, IDX, OLD, (1 << 64) - 1, 0))
    def test_anchors(self):
        for mod in MODULES:
            # identity index picks table A unchanged
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: pack(OLD), 17: pack(list(range(64))), 18: pack(TB)})
            m.step(dec(mod, [98, 178, 117, 66, 125, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            # index 64+i picks table B
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: pack(OLD), 17: pack([64 + i for i in range(64)]), 18: pack(TB)})
            m.step(dec(mod, [98, 178, 117, 66, 125, 210]))
            self.assertEqual(m.zmm[2], pack(TB))
            # index bit7 ignored: 128+i same as i
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={2: pack(OLD), 17: pack([128 + i for i in range(64)]), 18: pack(TB)})
            m.step(dec(mod, [98, 178, 117, 66, 125, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            # zeroing with empty mask clears, merging keeps
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TB)})
            m.step(dec(mod, [98, 178, 117, 194, 125, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(IDX), 18: pack(TB)})
            m.step(dec(mod, [98, 178, 117, 66, 125, 210])); self.assertEqual(m.zmm[2], pack(OLD))
if __name__ == "__main__": unittest.main()
