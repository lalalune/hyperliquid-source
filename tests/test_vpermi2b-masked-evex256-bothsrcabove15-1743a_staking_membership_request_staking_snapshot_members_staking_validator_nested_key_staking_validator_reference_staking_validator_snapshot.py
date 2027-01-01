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
OLD = [195, 202, 209, 216, 223, 230, 237, 244, 251, 194, 201, 208, 215, 222, 229, 236, 243, 250, 193, 200, 207, 214, 221, 228, 235, 242, 249, 192, 199, 206, 213, 220]
T1 = [16, 19, 22, 25, 28, 31, 34, 37, 40, 43, 46, 49, 52, 55, 58, 61, 64, 67, 70, 73, 76, 79, 82, 85, 88, 91, 94, 97, 100, 103, 106, 109]
T2 = [222, 220, 218, 216, 214, 212, 210, 208, 206, 204, 202, 200, 198, 196, 194, 192, 190, 188, 186, 184, 182, 180, 178, 176, 174, 172, 170, 168, 166, 164, 162, 160]
def model(t1, t2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            idx = old[lane] & 0x3F
            out.append(t1[idx] if idx < 32 else t2[idx - 32])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 34, 117, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 162, 117, 210], 2, ('x', 18), 282, 6), ([98, 50, 5, 167, 117, 248], 15, ('x', 16), 511, 6), ([98, 146, 125, 33, 117, 199], 0, ('x', 31), 257, 6), ([98, 50, 53, 35, 117, 204], 9, ('x', 20), 403, 6), ([98, 18, 93, 165, 117, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 38, 117, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 36, 117, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 34, 117, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 33, 117, 201], 1, ('x', 17), 273, 6), ([98, 178, 125, 33, 117, 232], 5, ('x', 16), 257, 6), ([98, 18, 5, 39, 117, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2b", ("x", a), b, 1, cc, size))
                base = [98, 178, 117, 34, 117, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 118), (4, 119), (4, 54), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 1103806595071, 4042322160]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 34, 117, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(T1, T2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(T1), 18: pack(T2)})
                    m.step(dec(mod, [98, 178, 117, 162, 117, 210]))
                    self.assertEqual(m.zmm[2], model(T1, T2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1 << 32) - 1}, zmm={15: pack(OLD), 31: pack(T1), 16: pack(T2)})
                m.step(dec(mod, [98, 50, 5, 167, 117, 248]))
                self.assertEqual(m.zmm[15], model(T1, T2, OLD, (1 << 32) - 1, 1))
                m = machine(mod, k={1: 0xAAAAAAAA}, zmm={0: pack(OLD), 16: pack(T1), 31: pack(T2)})
                m.step(dec(mod, [98, 146, 125, 33, 117, 199]))
                self.assertEqual(m.zmm[0], model(T1, T2, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 25: pack(T1), 20: pack(T2)})
                m.step(dec(mod, [98, 50, 53, 35, 117, 204]))
                self.assertEqual(m.zmm[9], model(T1, T2, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={1: (1 << 32) - 1}, zmm={1: pack(OLD), 17: pack(T1)})
                m.step(dec(mod, [98, 178, 117, 33, 117, 201]))
                self.assertEqual(m.zmm[1], model(T1, T1, OLD, (1 << 32) - 1, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1 << 32) - 1}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 34, 117, 210]))
            self.assertEqual(m.zmm[2], model(T1, T2, OLD, (1 << 32) - 1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 34, 117, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 162, 117, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAAAAAA}, zmm={2: pack(OLD), 17: pack(T1), 18: pack(T2)})
            m.step(dec(mod, [98, 178, 117, 162, 117, 210]))
            self.assertEqual(m.zmm[2], model(T1, T2, OLD, 0xAAAAAAAA, 1))
if __name__ == "__main__": unittest.main()
