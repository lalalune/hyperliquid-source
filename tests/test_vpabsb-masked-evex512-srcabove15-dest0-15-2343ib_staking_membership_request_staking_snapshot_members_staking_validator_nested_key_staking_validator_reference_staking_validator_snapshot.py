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
SRC = [128, 255, 127, 0, 159, 196, 233, 14, 128, 255, 127, 0, 199, 236, 17, 54, 128, 255, 127, 0, 239, 20, 57, 94, 128, 255, 127, 0, 23, 60, 97, 134, 128, 255, 127, 0, 63, 100, 137, 174, 128, 255, 127, 0, 103, 140, 177, 214, 128, 255, 127, 0, 143, 180, 217, 254, 128, 255, 127, 0, 183, 220, 1, 38]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223]
def model(src, old, mask, z):
    out = []
    for lane in range(64):
        if mask >> lane & 1:
            v = src[lane]
            out.append(v if v < 128 else 256 - v)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 125, 74, 28, 209], 2, ('x', 17), 2, 6), ([98, 178, 125, 202, 28, 209], 2, ('x', 17), 10, 6), ([98, 18, 125, 207, 28, 255], 15, ('x', 31), 15, 6), ([98, 178, 125, 73, 28, 192], 0, ('x', 16), 1, 6), ([98, 18, 125, 75, 28, 205], 9, ('x', 29), 3, 6), ([98, 50, 125, 205, 28, 196], 8, ('x', 20), 13, 6), ([98, 178, 125, 78, 28, 251], 7, ('x', 19), 6, 6), ([98, 178, 125, 76, 28, 221], 3, ('x', 21), 4, 6), ([98, 50, 125, 74, 28, 230], 12, ('x', 22), 2, 6), ([98, 178, 125, 73, 28, 201], 1, ('x', 17), 1, 6), ([98, 146, 125, 73, 28, 232], 5, ('x', 24), 1, 6), ([98, 50, 125, 79, 28, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpabsb", ("x", a), b, 64, cc, size))
                base = [98, 178, 125, 74, 28, 209]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 253), (2, 117), (2, 5), (2, 121), (2, 124), (2, 126), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 27), (4, 29), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 18446744073709551615, 12297829382473034410, 6148914691236517205, 9223372036854775809, 255, 18374966859414961920, 81985529216486895]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 74, 28, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC)})
                    m.step(dec(mod, [98, 178, 125, 202, 28, 209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<64)-1}, zmm={31: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 207, 28, 255]))
                self.assertEqual(m.zmm[15], model(SRC, [0] * 64, (1<<64)-1, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={16: pack(SRC)})
                m.step(dec(mod, [98, 178, 125, 73, 28, 192]))
                self.assertEqual(m.zmm[0], model(SRC, [0] * 64, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={29: pack(SRC)})
                m.step(dec(mod, [98, 18, 125, 75, 28, 205]))
                self.assertEqual(m.zmm[9], model(SRC, [0] * 64, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: (1<<64)-1}, zmm={20: pack(SRC)})
                m.step(dec(mod, [98, 50, 125, 205, 28, 196]))
                self.assertEqual(m.zmm[8], model(SRC, [0] * 64, (1<<64)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xAAAAAAAAAAAAAAAA}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 28, 209]))
            self.assertEqual(m.zmm[2] & 0xFF, OLD[0])
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, 0x01)
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, OLD[2])
            m = machine(mod, k={2: (1<<64)-1}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 28, 209]))
            self.assertEqual(m.zmm[2] & 0xFF, 0x80)
            self.assertEqual((m.zmm[2] >> 8) & 0xFF, 0x01)
            self.assertEqual((m.zmm[2] >> 16) & 0xFF, 0x7F)
            self.assertEqual((m.zmm[2] >> 24) & 0xFF, 0x00)
            self.assertEqual(m.zmm[2], model(SRC, OLD, (1<<64)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 28, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 202, 28, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1<<63}, zmm={2: pack(OLD), 17: pack(SRC)})
            m.step(dec(mod, [98, 178, 125, 74, 28, 209]))
            v = SRC[63]
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, v if v < 128 else 256 - v)
            self.assertEqual(m.zmm[2] & ((1<<504)-1), pack(OLD) & ((1<<504)-1))
if __name__ == "__main__": unittest.main()
