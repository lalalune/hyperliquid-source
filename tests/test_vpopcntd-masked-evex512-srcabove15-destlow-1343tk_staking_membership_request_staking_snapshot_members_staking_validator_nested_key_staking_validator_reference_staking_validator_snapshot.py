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
def pack_d(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def unpack_d(value):
    return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
OLD = [0xA0 + i for i in range(16)]
SRC = [0, 1, 3, 7, 0xFF, 0xFFFF, 0xFFFFFFFF, 0x80000000, 0xAAAAAAAA, 0x55555555, 0x12345678, 0xF0F0F0F0, 0x0F0F0F0F, 0x80000001, 0x7FFFFFFF, 0xDEADBEEF]
SRCB = [0xFFFFFFFF - i for i in range(16)]
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(bin(src[lane] & 0xFFFFFFFF).count("1"))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_d(out)
ALL = 0xFFFF
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,125,74,85,209], 2, ('x', 17), 2), ([98,178,125,202,85,209], 2, ('x', 17), 10), ([98,18,125,207,85,255], 15, ('x', 31), 15), ([98,178,125,73,85,192], 0, ('x', 16), 1), ([98,50,125,75,85,204], 9, ('x', 20), 3), ([98,18,125,205,85,197], 8, ('x', 29), 13), ([98,178,125,78,85,251], 7, ('x', 19), 6), ([98,178,125,76,85,221], 3, ('x', 21), 4), ([98,50,125,74,85,230], 12, ('x', 22), 2), ([98,178,125,73,85,201], 1, ('x', 17), 1), ([98,146,125,73,85,232], 5, ('x', 24), 1), ([98,50,125,79,85,208], 10, ('x', 16), 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpopcntd", ("x", a), b, 64, cc, 6))
                base = [98,178,125,74,85,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,177),(1,176),(2,253),(2,124),(2,126),(2,127),(2,117),(2,109),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,84),(4,86),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C, 0x0001, 0x8000]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
                    m.step(dec(mod, [98,178,125,74,85,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
                    m.step(dec(mod, [98,178,125,202,85,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_d(OLD), 31: pack_d(SRCB)})
                m.step(dec(mod, [98,18,125,207,85,255])); self.assertEqual(m.zmm[15], model(SRCB, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack_d(OLD), 16: pack_d(SRC)})
                m.step(dec(mod, [98,178,125,73,85,192])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack_d(OLD), 20: pack_d(SRCB)})
                m.step(dec(mod, [98,50,125,75,85,204])); self.assertEqual(m.zmm[9], model(SRCB, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_d(OLD), 29: pack_d(SRC)})
                m.step(dec(mod, [98,18,125,205,85,197])); self.assertEqual(m.zmm[8], model(SRC, OLD, ALL, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,74,85,209]))
            self.assertEqual(unpack_d(m.zmm[2]), [0, 1, 2, 3, 8, 16, 32, 1, 16, 16, 13, 16, 16, 2, 31, 24])
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,74,85,209])); self.assertEqual(m.zmm[2], pack_d(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,202,85,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,74,85,209]))
            self.assertEqual(unpack_d(m.zmm[2]), [0xA0, 1, 0xA2, 3, 0xA4, 16, 0xA6, 1, 0xA8, 16, 0xAA, 16, 0xAC, 2, 0xAE, 24])
            m = machine(mod, k={2: 0x8001}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,74,85,209]))
            self.assertEqual(unpack_d(m.zmm[2])[0], 0); self.assertEqual(unpack_d(m.zmm[2])[15], 24)
            self.assertEqual(unpack_d(m.zmm[2])[1:15], OLD[1:15])
            m = machine(mod, k={2: 0xAAAA}, zmm={2: pack_d(OLD), 17: pack_d(SRC)})
            m.step(dec(mod, [98,178,125,202,85,209]))
            self.assertEqual(unpack_d(m.zmm[2]), [0, 1, 0, 3, 0, 16, 0, 1, 0, 16, 0, 16, 0, 2, 0, 24])
if __name__ == "__main__": unittest.main()
