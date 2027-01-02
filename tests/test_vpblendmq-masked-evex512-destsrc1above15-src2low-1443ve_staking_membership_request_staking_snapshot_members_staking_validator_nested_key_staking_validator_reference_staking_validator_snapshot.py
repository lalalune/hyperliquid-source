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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
def model(src1, src2, mask, z):
    out = []
    for i in range(8):
        out.append(src2[i] if mask >> i & 1 else 0 if z else src1[i])
    return pack_q(out)
SRC1 = [0x1111111111111111 * (i + 1) for i in range(8)]
SRC2 = [0x8000000000000000 + 0x0101010101010101 * i for i in range(8)]
OLD = [0xDEADBEEFDEADBEEF] * 8
class DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, aaa, z, s1 in [([98,226,237,66,100,204], 17, 4, 2, 0, 18), ([98,226,237,194,100,204], 17, 4, 2, 1, 18), ([98,66,253,199,100,255], 31, 15, 7, 1, 16), ([98,226,133,65,100,192], 16, 0, 1, 0, 31), ([98,66,181,67,100,192], 24, 8, 3, 0, 25), ([98,194,213,69,100,225], 20, 9, 5, 0, 21), ([98,66,149,70,100,228], 28, 12, 6, 0, 29), ([98,226,141,68,100,223], 19, 7, 4, 0, 30), ([98,194,245,66,100,242], 22, 10, 2, 0, 17), ([98,226,245,65,100,204], 17, 4, 1, 0, 17), ([98,66,133,71,100,246], 30, 14, 7, 0, 31), ([98,226,229,195,100,211], 18, 3, 3, 1, 19)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpblendmq", ("x", a), ("x", b), 64, aaa | z << 3 | s1 << 4, 6))
                base = [98,226,237,66,100,204]
                bad = []
                for idx, val in [(1,162),(1,242),(1,225),(1,227),(1,230),(2,109),(2,233),(2,236),(2,238),(2,239),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,101),(4,102),(5,140),(5,76),(5,12)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0b10101010, 0b01010101, 0b00001111, 0b11110000, 0b10000001, 0b00111100]:
                    for z, raw in [(0, [98,226,237,66,100,204]), (1, [98,226,237,194,100,204])]:
                        m = machine(mod, k={2: mask}, zmm={17: pack_q(OLD), 18: pack_q(SRC1), 4: pack_q(SRC2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(SRC1, SRC2, mask, z), (mask, z))
                        self.assertEqual(m.xmm[17], model(SRC1, SRC2, mask, z) & ((1 << 128) - 1))
                m = machine(mod, k={7: 0b10100101}, zmm={31: pack_q(OLD), 16: pack_q(SRC1), 15: pack_q(SRC2)})
                m.step(dec(mod, [98,66,253,199,100,255])); self.assertEqual(m.zmm[31], model(SRC1, SRC2, 0b10100101, 1))
                m = machine(mod, k={1: 0b11100000}, zmm={16: pack_q(OLD), 31: pack_q(SRC1), 0: pack_q(SRC2)})
                m.step(dec(mod, [98,226,133,65,100,192])); self.assertEqual(m.zmm[16], model(SRC1, SRC2, 0b11100000, 0))
                m = machine(mod, k={1: 0b00000111}, zmm={17: pack_q(SRC1), 4: pack_q(SRC2)})
                m.step(dec(mod, [98,226,245,65,100,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, 0b00000111, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={17: pack_q(OLD), 18: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,226,237,66,100,204])); self.assertEqual(m.zmm[17], pack_q(SRC1))
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_q(OLD), 18: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,226,237,66,100,204])); self.assertEqual(m.zmm[17], pack_q(SRC2))
            m = machine(mod, k={2: 0}, zmm={17: pack_q(OLD), 18: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,226,237,194,100,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1}, zmm={17: pack_q(OLD), 18: pack_q(SRC1), 4: pack_q(SRC2)})
            m.step(dec(mod, [98,226,237,66,100,204]))
            self.assertEqual(m.zmm[17] & ((1 << 64) - 1), SRC2[0])
            self.assertEqual((m.zmm[17] >> 64) & ((1 << 64) - 1), SRC1[1])
if __name__ == "__main__": unittest.main()
