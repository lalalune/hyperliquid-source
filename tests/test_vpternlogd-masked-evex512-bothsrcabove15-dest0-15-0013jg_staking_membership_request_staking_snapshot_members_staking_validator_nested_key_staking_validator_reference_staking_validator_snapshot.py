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
SRCB = [4278255360, 252645135, 878082202, 1164413355, 4278255360, 252645135, 2023406814, 2309737967, 4278255360, 252645135, 3168731426, 3455062579, 4278255360, 252645135, 19088742, 305419895]
SRCC = [4294901760, 858993459, 2343423985, 2360266994, 4294901760, 858993459, 2410796021, 2427639030, 4294901760, 858993459, 2478168057, 2495011066, 4294901760, 858993459, 2545540093, 2562383102]
OLD = [2684354560, 2701197569, 2718040578, 2734883587, 2751726596, 2768569605, 2785412614, 2802255623, 2819098632, 2835941641, 2852784650, 2869627659, 2886470668, 2903313677, 2920156686, 2936999695]
def model(old, srcb, srcc, mask, z, imm):
    # dest is also first source A; imm bit (A<<2)|(B<<1)|C per bit
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            val = 0
            for bit in range(32):
                a = (old[lane] >> bit) & 1
                b = (srcb[lane] >> bit) & 1
                c = (srcc[lane] >> bit) & 1
                val |= ((imm >> ((a << 2) | (b << 1) | c)) & 1) << bit
            out.append(val)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 117, 66, 37, 210, 150], 2, ('x', 18), 77074, 7), ([98, 179, 117, 194, 37, 210, 150], 2, ('x', 18), 77082, 7), ([98, 19, 5, 199, 37, 255, 255], 15, ('x', 31), 131071, 7), ([98, 179, 125, 65, 37, 192, 0], 0, ('x', 16), 257, 7), ([98, 51, 21, 67, 37, 204, 254], 9, ('x', 20), 130515, 7), ([98, 19, 93, 197, 37, 197, 1], 8, ('x', 29), 845, 7), ([98, 179, 29, 70, 37, 251, 128], 7, ('x', 19), 65990, 7), ([98, 179, 13, 68, 37, 221, 85], 3, ('x', 21), 44004, 7), ([98, 51, 101, 66, 37, 230, 170], 12, ('x', 22), 87346, 7), ([98, 179, 117, 65, 37, 201, 60], 1, ('x', 17), 30993, 7), ([98, 147, 61, 65, 37, 232, 195], 5, ('x', 24), 100225, 7), ([98, 51, 5, 71, 37, 208, 15], 10, ('x', 16), 8183, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogd", ("x", a), b, 32, cc, size))
                base = [98, 179, 117, 66, 37, 210, 150]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 178), (1, 243), (1, 163), (1, 187), (1, 183), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 36), (4, 38), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 255, 65280, 4660]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRCB), 18: pack(SRCC)})
                    m.step(dec(mod, [98, 179, 117, 66, 37, 210, 150]))
                    self.assertEqual(m.zmm[2], model(OLD, SRCB, SRCC, mask, 0, 0x96), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, SRCB, SRCC, mask, 0, 0x96) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRCB), 18: pack(SRCC)})
                    m.step(dec(mod, [98, 179, 117, 194, 37, 210, 150]))
                    self.assertEqual(m.zmm[2], model(OLD, SRCB, SRCC, mask, 1, 0x96), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(SRCB)})
                m.step(dec(mod, [98, 19, 5, 199, 37, 255, 255]))
                self.assertEqual(m.zmm[15], (1 << 512) - 1)
                self.assertEqual(m.zmm[15], model(OLD, SRCB, SRCB, 0xFFFF, 1, 0xFF))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(SRCC)})
                m.step(dec(mod, [98, 179, 125, 65, 37, 192, 0]))
                self.assertEqual(m.zmm[0], 0)
                self.assertEqual(m.zmm[0], model([0] * 16, SRCC, SRCC, 0x5555, 0, 0x00))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRCB), 20: pack(SRCC)})
                m.step(dec(mod, [98, 51, 21, 67, 37, 204, 254]))
                self.assertEqual(m.zmm[9], model(OLD, SRCB, SRCC, 0xAAAA, 0, 0xFE))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 20: pack(SRCB), 29: pack(SRCC)})
                m.step(dec(mod, [98, 19, 93, 197, 37, 197, 1]))
                self.assertEqual(m.zmm[8], model(OLD, SRCB, SRCC, 0xFFFF, 1, 0x01))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x96 is A xor B xor C, A = old dest
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack(OLD), 17: pack(SRCB), 18: pack(SRCC)})
            m.step(dec(mod, [98, 179, 117, 66, 37, 210, 150]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, OLD[1] ^ SRCB[1] ^ SRCC[1])
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRCB), 18: pack(SRCC)})
            m.step(dec(mod, [98, 179, 117, 66, 37, 210, 150]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, OLD[0] ^ SRCB[0] ^ SRCC[0])
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, OLD[15] ^ SRCB[15] ^ SRCC[15])
            self.assertEqual(m.zmm[2], model(OLD, SRCB, SRCC, 0xFFFF, 0, 0x96))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRCB), 18: pack(SRCC)})
            m.step(dec(mod, [98, 179, 117, 66, 37, 210, 150])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRCB), 18: pack(SRCC)})
            m.step(dec(mod, [98, 179, 117, 194, 37, 210, 150])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={2: pack(OLD), 17: pack(SRCB), 18: pack(SRCC)})
            m.step(dec(mod, [98, 179, 117, 66, 37, 210, 150]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, OLD[15] ^ SRCB[15] ^ SRCC[15])
            self.assertEqual(m.zmm[2] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
