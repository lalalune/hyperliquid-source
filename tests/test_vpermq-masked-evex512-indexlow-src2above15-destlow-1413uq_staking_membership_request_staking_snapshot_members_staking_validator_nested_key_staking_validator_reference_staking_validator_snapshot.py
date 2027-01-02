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
def unpack_q(value):
    return [(value >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
OLD = [0xA000000000000000 + i for i in range(8)]
SRC = [0xB000000000000000 + 0x111111111111111 * i for i in range(8)]
IDX = [7, 0, 5, 2, 6, 1, 4, 3]
IDX2 = [8, 15, 0xFFFFFFFFFFFFFFFF, 3, 9, 2, 1, 0]
def model(idx, src, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(src[idx[lane] & 7])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_q(out)
ALL = 0xFF
class MaskedReg512IndexLowSrc2Above15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,74,54,209], 2, ('x', 17), 50), ([98,178,229,202,54,209], 2, ('x', 17), 58), ([98,18,133,207,54,255], 15, ('x', 31), 255), ([98,178,253,73,54,192], 0, ('x', 16), 1), ([98,50,213,75,54,204], 9, ('x', 20), 83), ([98,18,157,205,54,197], 8, ('x', 29), 205), ([98,178,245,78,54,251], 7, ('x', 19), 22), ([98,178,141,76,54,221], 3, ('x', 21), 228), ([98,50,205,74,54,230], 12, ('x', 22), 98), ([98,178,237,73,54,201], 1, ('x', 17), 33), ([98,146,181,73,54,232], 5, ('x', 24), 145), ([98,50,221,79,54,208], 10, ('x', 16), 71)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermq", ("x", a), b, 8, cc, 6))
                base = [98,178,229,74,54,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,186),(1,182),(2,101),(2,225),(2,228),(2,230),(2,231),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,53),(4,55),(4,0),(5,145),(5,81),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x01, 0x80]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 3: pack_q(IDX), 17: pack_q(SRC)})
                    m.step(dec(mod, [98,178,229,74,54,209]))
                    self.assertEqual(m.zmm[2], model(IDX, SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(IDX, SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 3: pack_q(IDX), 17: pack_q(SRC)})
                    m.step(dec(mod, [98,178,229,202,54,209]))
                    self.assertEqual(m.zmm[2], model(IDX, SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_q(OLD), 31: pack_q(SRC)})
                m.step(dec(mod, [98,18,133,207,54,255])); self.assertEqual(m.zmm[15], model(OLD, SRC, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_q(OLD), 16: pack_q(SRC)})
                m.step(dec(mod, [98,178,253,73,54,192])); self.assertEqual(m.zmm[0], model(OLD, SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_q(OLD), 5: pack_q(IDX2), 20: pack_q(SRC)})
                m.step(dec(mod, [98,50,213,75,54,204])); self.assertEqual(m.zmm[9], model(IDX2, SRC, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_q(OLD), 12: pack_q(IDX), 29: pack_q(SRC)})
                m.step(dec(mod, [98,18,157,205,54,197])); self.assertEqual(m.zmm[8], model(IDX, SRC, OLD, ALL, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 3: pack_q(IDX), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,229,74,54,209])); self.assertEqual(unpack_q(m.zmm[2]), [SRC[i] for i in IDX])
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 3: pack_q(IDX), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,229,74,54,209])); self.assertEqual(m.zmm[2], pack_q(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 3: pack_q(IDX), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,229,202,54,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_q(OLD), 3: pack_q(IDX), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,229,74,54,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [OLD[i] if i % 2 == 0 else SRC[IDX[i]] for i in range(8)])
            m = machine(mod, k={2: 0x81}, zmm={2: pack_q(OLD), 3: pack_q(IDX), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,229,74,54,209]))
            want = list(OLD); want[0] = SRC[7]; want[7] = SRC[3]
            self.assertEqual(unpack_q(m.zmm[2]), want)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_q(OLD), 3: pack_q(IDX), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,229,202,54,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [0 if i % 2 == 0 else SRC[IDX[i]] for i in range(8)])
            # index high bits ignored: 8->0, 15->7, all-ones->7
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 3: pack_q(IDX2), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,229,74,54,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [SRC[i & 7] for i in IDX2])
            # dest aliases index: old index read before write
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(IDX), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,237,74,54,209])); self.assertEqual(m.zmm[2], pack_q([SRC[i] for i in IDX]))
if __name__ == "__main__": unittest.main()
