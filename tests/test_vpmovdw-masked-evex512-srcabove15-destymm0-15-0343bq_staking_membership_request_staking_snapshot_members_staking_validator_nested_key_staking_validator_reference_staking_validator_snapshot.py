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
def pack32(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
def pack16(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC = [305419896, 4294901761, 65535, 2882400001, 0, 4294967295, 2147516415, 2147450880, 3735928559, 16909060, 4278255360, 16711935, 324508639, 610839776, 2576976008, 65538]
OLD = [4369, 8738, 13107, 17476, 21845, 26214, 30583, 34952, 39321, 43690, 48059, 52428, 56797, 61166, 65535, 4368]
def model(src, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(src[lane] & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane] & 0xFFFF)
    return pack16(out)
class MaskedReg512SrcAbove15DestYmm(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,126,74,51,202],2,17,2),([98,226,126,202,51,202],2,17,10),([98,66,126,207,51,255],15,31,15),([98,226,126,73,51,192],0,16,1),([98,66,126,75,51,233],9,29,3),([98,194,126,205,51,224],8,20,13),([98,98,126,78,51,231],7,28,6),([98,98,126,76,51,243],3,30,4),([98,194,126,74,51,220],12,19,2),([98,226,126,73,51,201],1,17,1),([98,98,126,73,51,197],5,24,1),([98,66,126,79,51,250],10,31,7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovdw", ("x", a), ("x", b), 16, cc, 6))
                base = [98,226,126,74,51,202]
                bad = []
                for idx, val in [(1,242),(1,162),(1,227),(1,225),(1,224),(1,230),(1,234),(2,254),(2,124),(2,125),(2,127),(2,118),(2,6),(3,10),(3,42),(3,106),(3,90),(3,66),(3,72),(4,50),(4,52),(4,0),(4,255),(5,10),(5,74),(5,138)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack16(OLD) | (((1 << 256) - 1) << 256), 17: pack32(SRC)})
                    m.step(dec(mod, [98,226,126,74,51,202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack16(OLD) | (((1 << 256) - 1) << 256), 17: pack32(SRC)})
                    m.step(dec(mod, [98,226,126,202,51,202]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 65535}, zmm={15: pack16(OLD), 31: pack32(SRC)})
                m.step(dec(mod, [98,66,126,207,51,255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 65535, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack16(OLD), 16: pack32(SRC)})
                m.step(dec(mod, [98,226,126,73,51,192]))
                self.assertEqual(m.zmm[0], model(SRC, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack16(OLD), 29: pack32(SRC)})
                m.step(dec(mod, [98,66,126,75,51,233]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 65535}, zmm={8: pack16(OLD), 20: pack32(SRC)})
                m.step(dec(mod, [98,194,126,205,51,224]))
                self.assertEqual(m.zmm[8], model(SRC, OLD, 65535, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 65535}, zmm={2: pack16(OLD) | (((1 << 256) - 1) << 256), 17: pack32(SRC)})
            m.step(dec(mod, [98,226,126,74,51,202]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(16)]
            self.assertEqual(lanes[0], 0x5678)
            self.assertEqual(lanes[1], 0x0001)
            self.assertEqual(lanes[2], 0xFFFF)
            self.assertEqual(lanes[3], 0xEF01)
            self.assertEqual(lanes[8], 0xBEEF)
            self.assertEqual(lanes[15], 0x0002)
            self.assertEqual(m.zmm[2] >> 256, 0)
            self.assertEqual(m.zmm[2], model(SRC, OLD, 65535, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack16(OLD), 17: pack32(SRC)})
            m.step(dec(mod, [98,226,126,74,51,202])); self.assertEqual(m.zmm[2], pack16(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack16(OLD), 17: pack32(SRC)})
            m.step(dec(mod, [98,226,126,202,51,202])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 32768}, zmm={2: pack16(OLD), 17: pack32(SRC)})
            m.step(dec(mod, [98,226,126,74,51,202]))
            self.assertEqual((m.zmm[2] >> 240) & 0xFFFF, 0x0002)
            self.assertEqual(m.zmm[2] & ((1 << 240) - 1), pack16(OLD) & ((1 << 240) - 1))
if __name__ == "__main__": unittest.main()
