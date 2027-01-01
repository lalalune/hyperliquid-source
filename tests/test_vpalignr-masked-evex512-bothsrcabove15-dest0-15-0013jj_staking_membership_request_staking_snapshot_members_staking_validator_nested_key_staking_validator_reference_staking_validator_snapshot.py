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
SRC1 = [128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191]
SRC2 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63]
OLD = [64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127]
def model(src1, src2, old, mask, z, imm):
    aligned = [0] * 64
    for lane128 in range(4):
        cat = src2[lane128*16:(lane128+1)*16] + src1[lane128*16:(lane128+1)*16]
        for i in range(16):
            aligned[lane128*16+i] = cat[i+imm] if i+imm < 32 else 0
    out = []
    for lane in range(64):
        if mask >> lane & 1: out.append(aligned[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 117, 66, 15, 210, 5], 2, ('x', 18), 2834, 7), ([98, 179, 117, 194, 15, 210, 5], 2, ('x', 18), 2842, 7), ([98, 19, 5, 199, 15, 255, 31], 15, ('x', 31), 16383, 7), ([98, 179, 125, 65, 15, 192, 255], 0, ('x', 16), 130817, 7), ([98, 51, 21, 67, 15, 204, 16], 9, ('x', 20), 8659, 7), ([98, 19, 93, 197, 15, 197, 0], 8, ('x', 29), 333, 7), ([98, 179, 29, 70, 15, 251, 1], 7, ('x', 19), 966, 7), ([98, 179, 13, 68, 15, 221, 32], 3, ('x', 21), 16868, 7), ([98, 51, 101, 66, 15, 230, 17], 12, ('x', 22), 9010, 7), ([98, 179, 117, 65, 15, 201, 15], 1, ('x', 17), 7953, 7), ([98, 147, 61, 65, 15, 232, 33], 5, ('x', 24), 17281, 7), ([98, 51, 5, 71, 15, 208, 8], 10, ('x', 16), 4599, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpalignr", ("x", a), b, 64, cc, size))
                base = [98, 179, 117, 66, 15, 210, 5]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 178), (1, 243), (1, 163), (1, 187), (1, 183), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 14), (4, 16), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 255, 18374966859414961920, 81985529216486895]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 179, 117, 66, 15, 210, 5]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0, 5), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0, 5) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 179, 117, 194, 15, 210, 5]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1, 5), hex(mask))
                m = machine(mod, k={7: (1<<64)-1}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 19, 5, 199, 15, 255, 31]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, (1<<64)-1, 1, 31))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(SRC2)})
                m.step(dec(mod, [98, 179, 125, 65, 15, 192, 255]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, [0] * 64, 0x5555555555555555, 0, 255))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 51, 21, 67, 15, 204, 16]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, [0] * 64, 0xAAAAAAAAAAAAAAAA, 0, 16))
                m = machine(mod, k={5: (1<<64)-1}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 19, 93, 197, 15, 197, 0]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, (1<<64)-1, 1, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 117, 66, 15, 210, 5]))
            self.assertEqual(m.zmm[2] & 0xFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, SRC2[6])
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, OLD[2])
            m = machine(mod, k={2: (1<<64)-1}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 117, 66, 15, 210, 5]))
            self.assertEqual(m.zmm[2] & 0xFF, SRC2[5])
            self.assertEqual((m.zmm[2] >> 88) & 0xFF, SRC1[0])
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, SRC1[52])
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, (1<<64)-1, 0, 5))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 117, 66, 15, 210, 5])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 117, 194, 15, 210, 5])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<63}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 117, 66, 15, 210, 5]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, SRC1[52])
            self.assertEqual(m.zmm[2] & ((1<<504)-1), pack(OLD) & ((1<<504)-1))
if __name__ == "__main__": unittest.main()
