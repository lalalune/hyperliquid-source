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
def lz(v):
    v &= (1 << 64) - 1
    return 64 - v.bit_length() if v else 64
OLD = [0xA000000000000000 + i for i in range(8)]
SRC = [0, 1, 1 << 63, 0x8001, 0x00FF, 1 << 62, 0x0FFFFFFFFFFFFFFF, 0x0001000000000000]
SRCB = [0x8000000000000001 if i % 2 else 0x00FF for i in range(8)]
def model(src, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(lz(src[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_q(out)
ALL = 0xFF
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,253,74,68,209], 2, ('x', 17), 2), ([98,178,253,202,68,209], 2, ('x', 17), 10), ([98,18,253,207,68,255], 15, ('x', 31), 15), ([98,178,253,73,68,192], 0, ('x', 16), 1), ([98,50,253,75,68,204], 9, ('x', 20), 3), ([98,18,253,205,68,197], 8, ('x', 29), 13), ([98,178,253,78,68,251], 7, ('x', 19), 6), ([98,178,253,76,68,221], 3, ('x', 21), 4), ([98,50,253,74,68,230], 12, ('x', 22), 2), ([98,178,253,73,68,201], 1, ('x', 17), 1), ([98,146,253,73,68,232], 5, ('x', 24), 1), ([98,50,253,79,68,208], 10, ('x', 16), 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vplzcntq", ("x", a), b, 4, cc, 6))
                base = [98,178,253,74,68,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,177),(1,176),(2,252),(2,254),(2,255),(2,125),(2,237),(2,249),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,67),(4,69),(4,0),(5,81),(5,145),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0x01, 0x80]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
                    m.step(dec(mod, [98,178,253,74,68,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
                    m.step(dec(mod, [98,178,253,202,68,209]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_q(OLD), 31: pack_q(SRCB)})
                m.step(dec(mod, [98,18,253,207,68,255])); self.assertEqual(m.zmm[15], model(SRCB, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack_q(OLD), 16: pack_q(SRC)})
                m.step(dec(mod, [98,178,253,73,68,192])); self.assertEqual(m.zmm[0], model(SRC, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack_q(OLD), 20: pack_q(SRCB)})
                m.step(dec(mod, [98,50,253,75,68,204])); self.assertEqual(m.zmm[9], model(SRCB, OLD, 0xAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_q(OLD), 29: pack_q(SRC)})
                m.step(dec(mod, [98,18,253,205,68,197])); self.assertEqual(m.zmm[8], model(SRC, OLD, ALL, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,74,68,209])); self.assertEqual(unpack_q(m.zmm[2]), [lz(v) for v in SRC])
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,74,68,209])); self.assertEqual(m.zmm[2], pack_q(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,202,68,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,74,68,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [OLD[i] if i % 2 == 0 else lz(SRC[i]) for i in range(8)])
            m = machine(mod, k={2: 0x81}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,74,68,209]))
            want = list(OLD); want[0] = lz(SRC[0]); want[7] = lz(SRC[7])
            self.assertEqual(unpack_q(m.zmm[2]), want)
            m = machine(mod, k={2: 0xAA}, zmm={2: pack_q(OLD), 17: pack_q(SRC)})
            m.step(dec(mod, [98,178,253,202,68,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [0 if i % 2 == 0 else lz(SRC[i]) for i in range(8)])
            # per-qword extremes: 0->64, 1->63, 1<<63->0, 0x8001->48, 0x00FF->56
            ext = [0, 1, 1 << 63, 0x8001, 0x00FF, 1 << 62, 0x1234, 0xFFFFFFFFFFFFFFFF]
            m = machine(mod, k={2: ALL}, zmm={2: pack_q(OLD), 17: pack_q(ext)})
            m.step(dec(mod, [98,178,253,74,68,209]))
            self.assertEqual(unpack_q(m.zmm[2]), [64, 63, 0, 48, 56, 1, 51, 0])
if __name__ == "__main__": unittest.main()
