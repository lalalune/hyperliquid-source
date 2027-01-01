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
OLD = [286331153, 303174162, 320017171, 336860180, 353703189, 370546198, 387389207, 404232216, 421075225, 437918234, 454761243, 471604252, 488447261, 505290270, 522133279, 538976288]
SRC = [2147483649, 305419896, 3735928559, 1, 2863311530, 1431655765, 4278255360, 252645135, 4055616904, 2415085369, 774553834, 3428989595, 1788458060, 147926525, 2802362286, 1161830751]
CNT = [0, 1, 31, 32, 33, 63, 64, 4294967295, 2, 30, 16, 17, 4294967264, 32, 65, 7]
def rol(v, c):
    c &= 31
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF if c else v & 0xFFFFFFFF
def model(old, src, cnt, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(rol(src[lane], cnt[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 21, 210], 2, ("x", 18), 274, 6), ([98, 178, 117, 194, 21, 210], 2, ("x", 18), 282, 6), ([98, 18, 5, 199, 21, 255], 15, ("x", 31), 511, 6), ([98, 178, 125, 65, 21, 192], 0, ("x", 16), 257, 6), ([98, 50, 21, 67, 21, 204], 9, ("x", 20), 467, 6), ([98, 18, 93, 197, 21, 197], 8, ("x", 29), 333, 6), ([98, 178, 29, 70, 21, 251], 7, ("x", 19), 454, 6), ([98, 178, 13, 68, 21, 221], 3, ("x", 21), 484, 6), ([98, 50, 101, 66, 21, 230], 12, ("x", 22), 306, 6), ([98, 178, 117, 65, 21, 201], 1, ("x", 17), 273, 6), ([98, 146, 61, 195, 21, 232], 5, ("x", 24), 395, 6), ([98, 50, 5, 71, 21, 208], 10, ("x", 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vprolvd", ("x", a), b, 16, cc, size))
                base = [98, 178, 117, 66, 21, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 245), (2, 116), (2, 118), (2, 119), (2, 113), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 20), (4, 22), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x1234]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC), 18: pack(CNT)})
                    m.step(dec(mod, [98, 178, 117, 66, 21, 210]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC, CNT, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, SRC, CNT, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC), 18: pack(CNT)})
                    m.step(dec(mod, [98, 178, 117, 194, 21, 210]))
                    self.assertEqual(m.zmm[2], model(OLD, SRC, CNT, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 5, 199, 21, 255]))
                self.assertEqual(m.zmm[15], model(OLD, SRC, SRC, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD), 16: pack(CNT)})
                m.step(dec(mod, [98, 178, 125, 65, 21, 192]))
                self.assertEqual(m.zmm[0], model(OLD, CNT, CNT, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 29: pack(SRC), 20: pack(CNT)})
                m.step(dec(mod, [98, 50, 21, 67, 21, 204]))
                self.assertEqual(m.zmm[9], model(OLD, SRC, CNT, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD), 20: pack(SRC), 29: pack(CNT)})
                m.step(dec(mod, [98, 18, 93, 197, 21, 197]))
                self.assertEqual(m.zmm[8], model(OLD, SRC, CNT, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(SRC), 18: pack(CNT)})
            m.step(dec(mod, [98, 178, 117, 66, 21, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFF, SRC[0])
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFFFFFF, rol(SRC[1], 1))
            self.assertEqual((m.zmm[2] >> 96) & 0xFFFFFFFF, SRC[3])
            self.assertEqual((m.zmm[2] >> 128) & 0xFFFFFFFF, rol(SRC[4], 1))
            self.assertEqual(m.zmm[2], model(OLD, SRC, CNT, 0xFFFF, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC), 18: pack(CNT)})
            m.step(dec(mod, [98, 178, 117, 66, 21, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC), 18: pack(CNT)})
            m.step(dec(mod, [98, 178, 117, 194, 21, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<15}, zmm={2: pack(OLD), 17: pack(SRC), 18: pack(CNT)})
            m.step(dec(mod, [98, 178, 117, 66, 21, 210]))
            self.assertEqual((m.zmm[2] >> 480) & 0xFFFFFFFF, rol(SRC[15], CNT[15]))
            self.assertEqual(m.zmm[2] & ((1<<480)-1), pack(OLD) & ((1<<480)-1))
if __name__ == "__main__": unittest.main()
