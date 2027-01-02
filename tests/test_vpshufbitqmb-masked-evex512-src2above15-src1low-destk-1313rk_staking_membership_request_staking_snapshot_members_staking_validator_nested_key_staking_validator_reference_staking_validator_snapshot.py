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
def pack_b(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
DIAG = [1, 2, 4, 8, 16, 32, 64, 128]
SRC1 = DIAG + DIAG + [0xFF] * 8 + [0xAA] * 8 + [(i * 37 + 11) & 0xFF for i in range(32, 64)]
SRC1B = [(i * 91 + 5) & 0xFF for i in range(64)]
INDEX = list(range(8)) + [1, 2, 3, 4, 5, 6, 7, 0] + [0xF8 + i for i in range(8)] + list(range(8)) + [(i * 53 + 7) & 0xFF for i in range(32, 64)]
INDEXB = [(i * 29 + 3) & 0xFF for i in range(64)]
def model(src1, index, writemask):
    out = 0
    for i in range(64):
        if writemask >> i & 1:
            out |= ((src1[i] >> (index[i] & 7)) & 1) << i
    return out
ALL = (1 << 64) - 1
class MaskedReg512Src2Above15DestKSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 178, 101, 75, 143, 209], 2, ('x', 17), 51), ([98, 146, 5, 73, 143, 255], 7, ('x', 31), 241), ([98, 178, 125, 73, 143, 200], 1, ('x', 16), 1), ([98, 178, 53, 77, 143, 220], 3, ('x', 20), 149), ([98, 146, 13, 77, 143, 237], 5, ('x', 29), 229), ([98, 178, 117, 78, 143, 243], 6, ('x', 19), 22), ([98, 178, 45, 76, 143, 229], 4, ('x', 21), 164), ([98, 178, 77, 74, 143, 214], 2, ('x', 22), 98), ([98, 178, 109, 73, 143, 201], 1, ('x', 17), 33), ([98, 146, 61, 77, 143, 232], 5, ('x', 24), 133), ([98, 178, 69, 79, 143, 248], 7, ('x', 16), 119), ([98, 178, 101, 74, 143, 209], 2, ('x', 17), 50)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshufbitqmb", ("k", a), b, 64, cc, 6))
                base = [98, 178, 101, 75, 143, 209]
                bad = []
                for idx, val in [(1, 50), (1, 242), (1, 162), (1, 179), (1, 177), (1, 182), (2, 229), (2, 97), (2, 100), (2, 102), (2, 103), (3, 203), (3, 67), (3, 83), (3, 99), (3, 91), (3, 3), (3, 72), (4, 142), (4, 144), (4, 0), (5, 145), (5, 81), (5, 17), (5, 193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0xFF, 0xFF << 56, 1 << 63, 1, 0x0F0F0F0F0F0F0F0F, 0x123456789ABCDEF0]:
                    m = machine(mod, k={3: mask, 2: ALL}, zmm={3: pack_b(SRC1), 17: pack_b(INDEX)})
                    m.step(dec(mod, [98, 178, 101, 75, 143, 209]))
                    self.assertEqual(m.k[2], model(SRC1, INDEX, mask), hex(mask))
                m = machine(mod, k={1: ALL, 7: ALL}, zmm={15: pack_b(SRC1B), 31: pack_b(INDEXB)})
                m.step(dec(mod, [98, 146, 5, 73, 143, 255])); self.assertEqual(m.k[7], model(SRC1B, INDEXB, ALL))
                m = machine(mod, k={1: 0xAAAAAAAAAAAAAAAA}, zmm={0: pack_b(SRC1), 16: pack_b(INDEX)})
                m.step(dec(mod, [98, 178, 125, 73, 143, 200])); self.assertEqual(m.k[1], model(SRC1, INDEX, 0xAAAAAAAAAAAAAAAA))
                m = machine(mod, k={5: 0x5555555555555555}, zmm={9: pack_b(SRC1B), 20: pack_b(INDEX)})
                m.step(dec(mod, [98, 178, 53, 77, 143, 220])); self.assertEqual(m.k[3], model(SRC1B, INDEX, 0x5555555555555555))
                m = machine(mod, k={5: ALL}, zmm={14: pack_b(SRC1), 29: pack_b(INDEXB)})
                m.step(dec(mod, [98, 146, 13, 77, 143, 237])); self.assertEqual(m.k[5], model(SRC1, INDEXB, ALL))
                # dest equals writemask: writemask read before write
                for mask in [ALL, 0xAAAAAAAAAAAAAAAA, 0xFF]:
                    m = machine(mod, k={2: mask}, zmm={3: pack_b(SRC1), 17: pack_b(INDEX)})
                    m.step(dec(mod, [98, 178, 101, 74, 143, 209]))
                    self.assertEqual(m.k[2], model(SRC1, INDEX, mask), hex(mask))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL, 2: ALL}, zmm={3: pack_b(SRC1), 17: pack_b(INDEX)})
            m.step(dec(mod, [98, 178, 101, 75, 143, 209]))
            # bytes 0-7 diagonal bits all set -> 0xFF; 8-15 off by one -> 0;
            # 16-23 data 0xFF, index high bits ignored -> 0xFF;
            # 24-31 data 0xAA index 0-7 -> bits 1,3,5,7 -> 0xAA
            self.assertEqual(m.k[2] & 0xFFFFFFFF, 0xAAFF00FF)
            m = machine(mod, k={3: 0, 2: ALL}, zmm={3: pack_b(SRC1), 17: pack_b(INDEX)})
            m.step(dec(mod, [98, 178, 101, 75, 143, 209]))
            self.assertEqual(m.k[2], 0)  # clear writemask bits zeroed, not merged
            m = machine(mod, k={3: 0xFF, 2: ALL}, zmm={3: pack_b(SRC1), 17: pack_b(INDEX)})
            m.step(dec(mod, [98, 178, 101, 75, 143, 209])); self.assertEqual(m.k[2], 0xFF)
            m = machine(mod, k={3: 1 << 63, 2: ALL}, zmm={3: pack_b(SRC1), 17: pack_b(INDEX)})
            m.step(dec(mod, [98, 178, 101, 75, 143, 209]))
            self.assertEqual(m.k[2], model(SRC1, INDEX, 1 << 63))
            self.assertEqual(m.k[2] & ((1 << 63) - 1), 0)
if __name__ == "__main__": unittest.main()
