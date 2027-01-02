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
def pack_q(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
def model(old, idx, tab2, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            sel = idx[i] & 15
            out.append(old[sel] if sel < 8 else tab2[sel - 8])
        elif z: out.append(0)
        else: out.append(old[i])
    return pack_q(out)
OLD = [0x3FF0000000000000 + i for i in range(8)]
TAB2 = [0x4000000000000000 + 0x10 * i for i in range(8)]
IDX = [0, 15, 8, 7, 0xFFFFFFFFFFFFFFF9, 0x123456789ABCDEF3, 10, 4]
class Masked512AllAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,162,237,66,127,203], 17, 19, 2 | 18 << 4), ([98,162,237,194,127,203], 17, 19, 2 | 8 | 18 << 4), ([98,162,253,65,127,192], 16, 16, 1 | 16 << 4), ([98,2,133,199,127,255], 31, 31, 7 | 8 | 31 << 4), ([98,162,213,67,127,230], 20, 22, 3 | 21 << 4), ([98,2,181,197,127,194], 24, 26, 5 | 8 | 25 << 4), ([98,130,221,68,127,212], 18, 28, 4 | 20 << 4), ([98,34,245,198,127,225], 28, 17, 6 | 8 | 17 << 4), ([98,162,141,65,127,248], 23, 16, 1 | 30 << 4), ([98,130,133,71,127,192], 16, 24, 7 | 31 << 4)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2pd", ("x", a), ("x", b), 8, cc, 6))
                base = [98,162,237,66,127,203]
                bad = []
                for idx, val in [(1,226),(1,178),(1,161),(1,163),(1,170),(2,109),(2,233),(2,236),(2,238),(2,239),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,126),(4,22),(5,75),(5,11),(5,139)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask, z, raw in [(0xFF,0,[98,162,237,66,127,203]),(0xA5,0,[98,162,237,66,127,203]),(0xA5,1,[98,162,237,194,127,203]),(0x00,0,[98,162,237,66,127,203]),(0x00,1,[98,162,237,194,127,203]),(0x5A,1,[98,162,237,194,127,203])]:
                    m = machine(mod, k={2: mask}, zmm={17: pack_q(OLD), 18: pack_q(IDX), 19: pack_q(TAB2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[17], model(OLD, IDX, TAB2, mask, z))
                    self.assertEqual(m.xmm[17], model(OLD, IDX, TAB2, mask, z) & ((1 << 128) - 1))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack_q(OLD), 31: pack_q(OLD)})
                m.zmm[31] = pack_q(OLD)
                # dest==index==table2 aliasing: index lanes are OLD values, low nibble 0..7
                m.step(dec(mod, [98,2,133,199,127,255]))
                self.assertEqual(m.zmm[31], model(OLD, OLD, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0xFF}, zmm={23: pack_q(OLD), 30: pack_q(IDX), 16: pack_q(OLD)})
                m.step(dec(mod, [98,162,141,65,127,248]))
                self.assertEqual(m.zmm[23], model(OLD, IDX, OLD, 0xFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_q(OLD), 18: pack_q([0,1,2,3,4,5,6,7]), 19: pack_q(TAB2)})
            m.step(dec(mod, [98,162,237,66,127,203])); self.assertEqual(m.zmm[17], pack_q(OLD))
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_q(OLD), 18: pack_q([8,9,10,11,12,13,14,15]), 19: pack_q(TAB2)})
            m.step(dec(mod, [98,162,237,66,127,203])); self.assertEqual(m.zmm[17], pack_q(TAB2))
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_q(OLD), 18: pack_q([15,14,13,12,11,10,9,8]), 19: pack_q(TAB2)})
            m.step(dec(mod, [98,162,237,66,127,203])); self.assertEqual(m.zmm[17], pack_q(list(reversed(TAB2))))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(OLD), 18: pack_q(IDX), 19: pack_q(TAB2)})
            m.step(dec(mod, [98,162,237,194,127,203])); self.assertEqual(m.zmm[17], 0)
if __name__ == "__main__": unittest.main()
