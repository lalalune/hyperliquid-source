import struct, sys, unittest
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
    if isinstance(vals, int):
        return sum(((vals & 0xFF) << (8 * i)) for i in range(64))
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def srcval(v):
    # source register holds distinct upper bytes; only low byte broadcasts
    return (v & 0xFF) | (0x5A << 8) | (0xFF << 16) | (0x11 << 120)
SRC1 = 165
SRC2 = 60
OLD = [192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(64):
        computed = s1 & 0xFF
        if mask >> lane & 1: out.append(computed)
        elif z: out.append(0)
        else: out.append(old[lane] & 0xFF)
    return pack(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 125, 74, 120, 209], 2, ('x', 17), 2, 6), ([98, 178, 125, 202, 120, 209], 2, ('x', 17), 10, 6), ([98, 18, 125, 207, 120, 255], 15, ('x', 31), 15, 6), ([98, 178, 125, 73, 120, 192], 0, ('x', 16), 1, 6), ([98, 50, 125, 75, 120, 204], 9, ('x', 20), 3, 6), ([98, 18, 125, 205, 120, 197], 8, ('x', 29), 13, 6), ([98, 178, 125, 78, 120, 251], 7, ('x', 19), 6, 6), ([98, 178, 125, 76, 120, 221], 3, ('x', 21), 4, 6), ([98, 50, 125, 74, 120, 230], 12, ('x', 22), 2, 6), ([98, 178, 125, 73, 120, 201], 1, ('x', 17), 1, 6), ([98, 146, 125, 73, 120, 232], 5, ('x', 24), 1, 6), ([98, 50, 125, 79, 120, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpbroadcastb", ("x", a), b, 64, cc, size))
                base = [98, 178, 125, 74, 120, 209]
                bad = []
                for idx, val in [(1, 177), (1, 179), (1, 180), (1, 242), (1, 162), (1, 186), (1, 114), (2, 253), (2, 124), (2, 126), (2, 127), (2, 109), (2, 61), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (3, 72), (4, 119), (4, 121), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, (1<<64)-1, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, (1<<63)|1, 0xFF, 0xFF00FF00FF00FF00, 0x3C3C3C3C3C3C3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: srcval(SRC1), 18: srcval(SRC2)})
                    m.step(dec(mod, [98, 178, 125, 74, 120, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: srcval(SRC1), 18: srcval(SRC2)})
                    m.step(dec(mod, [98, 178, 125, 202, 120, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: (1<<64)-1}, zmm={15: pack(OLD), 31: srcval(SRC1)})
                m.step(dec(mod, [98, 18, 125, 207, 120, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, (1<<64)-1, 1))
                m = machine(mod, k={1: 0x5555555555555555}, zmm={0: pack(OLD), 16: srcval(SRC1)})
                m.step(dec(mod, [98, 178, 125, 73, 120, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x5555555555555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAAAAAAAAAA}, zmm={9: pack(OLD), 29: srcval(SRC1), 20: srcval(SRC2)})
                m.step(dec(mod, [98, 50, 125, 75, 120, 204]))
                self.assertEqual(m.zmm[9], model(SRC2, SRC1, OLD, 0xAAAAAAAAAAAAAAAA, 0))
                m = machine(mod, k={5: (1<<64)-1}, zmm={8: pack(OLD), 20: srcval(SRC1), 29: srcval(SRC2)})
                m.step(dec(mod, [98, 18, 125, 205, 120, 197]))
                self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, (1<<64)-1, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: (1<<64)-1}, zmm={2: pack(OLD), 17: srcval(SRC1), 18: srcval(SRC2)})
            m.step(dec(mod, [98, 178, 125, 74, 120, 209]))
            lanes = [(m.zmm[2] >> (8 * i)) & 0xFF for i in range(64)]
            self.assertEqual(lanes, [0xA5] * 64)
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, (1<<64)-1, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: srcval(SRC1), 18: srcval(SRC2)})
            m.step(dec(mod, [98, 178, 125, 74, 120, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: srcval(SRC1), 18: srcval(SRC2)})
            m.step(dec(mod, [98, 178, 125, 202, 120, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 63}, zmm={2: pack(OLD), 17: srcval(SRC1), 18: srcval(SRC2)})
            m.step(dec(mod, [98, 178, 125, 74, 120, 209]))
            self.assertEqual((m.zmm[2] >> 504) & 0xFF, 0xA5)
            self.assertEqual(m.zmm[2] & ((1 << 504) - 1), pack(OLD) & ((1 << 504) - 1))
if __name__ == "__main__": unittest.main()
