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
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
IDX = [0, 9, 15, 7, 8, 3, 12, 0xFFFFFFFFFFFFFFF5]
IDX2 = [15, 14, 13, 12, 11, 10, 9, 8]
T1 = [0x1111000000000000 + i for i in range(8)]
T2 = [0x2222000000000000 + i for i in range(8)]
def model(idx, t1, t2, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            sel = idx[i] & 0xF
            out.append(t1[sel] if sel < 8 else t2[sel - 8])
        else:
            out.append(0 if z else idx[i])
    return pack64(out)
ALL = 0xFF
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,226,213,67,126,228],20,('x',4),339),([98,226,213,195,126,228],20,('x',4),347),([98,226,253,65,126,192],16,('x',0),257),([98,66,133,199,126,255],31,('x',15),511),([98,66,149,69,126,201],25,('x',9),469),([98,194,245,194,126,214],18,('x',14),282),([98,194,141,70,126,251],23,('x',11),486),([98,98,237,68,126,218],27,('x',2),292),([98,226,189,67,126,207],17,('x',7),387),([98,66,253,65,126,240],30,('x',8),257),([98,194,165,71,126,221],19,('x',13),439),([98,98,205,66,126,229],28,('x',5),354)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2q", ("x", a), b, 8, cc, 6))
                base = [98,226,213,67,126,228]
                bad = []
                for idx, val in [(1,242),(1,162),(1,224),(1,225),(1,227),(1,234),(2,85),(2,209),(2,212),(2,214),(2,215),(3,83),(3,75),(3,3),(3,35),(3,99),(3,64),(4,125),(4,127),(4,119),(4,124),(5,36),(5,100),(5,164)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 1, 0x80, 0x5A, 0x1FF]:
                    m = machine(mod, k={3: mask}, zmm={20: pack64(IDX), 21: pack64(T1), 4: pack64(T2)})
                    m.step(dec(mod, [98,226,213,67,126,228]))
                    self.assertEqual(m.zmm[20], model(IDX, T1, T2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(IDX, T1, T2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack64(IDX), 21: pack64(T1), 4: pack64(T2)})
                    m.step(dec(mod, [98,226,213,195,126,228]))
                    self.assertEqual(m.zmm[20], model(IDX, T1, T2, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack64(IDX2), 15: pack64(T2)})
                m.step(dec(mod, [98,66,133,199,126,255])); self.assertEqual(m.zmm[31], model(IDX2, IDX2, T2, ALL, 1))
                m = machine(mod, k={1: 0x55}, zmm={30: pack64(IDX), 16: pack64(T1), 8: pack64(T2)})
                m.step(dec(mod, [98,66,253,65,126,240])); self.assertEqual(m.zmm[30], model(IDX, T1, T2, 0x55, 0))
                m = machine(mod, k={5: 0xAA}, zmm={25: pack64(IDX2), 29: pack64(T1), 9: pack64(T2)})
                m.step(dec(mod, [98,66,149,69,126,201])); self.assertEqual(m.zmm[25], model(IDX2, T1, T2, 0xAA, 0))
                m = machine(mod, k={2: ALL}, zmm={18: pack64(IDX), 17: pack64(T1), 14: pack64(T2)})
                m.step(dec(mod, [98,194,245,194,126,214])); self.assertEqual(m.zmm[18], model(IDX, T1, T2, ALL, 1))
                m = machine(mod, k={3: 0xAA}, zmm={20: pack64(IDX), 4: pack64(T2)})
                m.step(dec(mod, [98,226,221,67,126,228])); self.assertEqual(m.zmm[20], model(IDX, IDX, T2, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack64(IDX), 21: pack64(T1), 4: pack64(T2)})
            m.step(dec(mod, [98,226,213,67,126,228])); self.assertEqual(m.zmm[20], model(IDX, T1, T2, ALL, 0))
            m = machine(mod, k={3: 0}, zmm={20: pack64(IDX), 21: pack64(T1), 4: pack64(T2)})
            m.step(dec(mod, [98,226,213,67,126,228])); self.assertEqual(m.zmm[20], pack64(IDX))
            m = machine(mod, k={3: 0}, zmm={20: pack64(IDX), 21: pack64(T1), 4: pack64(T2)})
            m.step(dec(mod, [98,226,213,195,126,228])); self.assertEqual(m.zmm[20], 0)
            m = machine(mod, k={3: 0x80}, zmm={20: pack64(IDX), 21: pack64(T1), 4: pack64(T2)})
            m.step(dec(mod, [98,226,213,67,126,228]))
            self.assertEqual((m.zmm[20] >> 448) & ((1 << 64) - 1), T1[5])
            self.assertEqual(m.zmm[20] & ((1 << 448) - 1), pack64(IDX) & ((1 << 448) - 1))
            m = machine(mod, k={3: 1}, zmm={20: pack64(IDX), 21: pack64(T1), 4: pack64(T2)})
            m.step(dec(mod, [98,226,213,195,126,228]))
            self.assertEqual(m.zmm[20] & ((1 << 64) - 1), T1[0]); self.assertEqual(m.zmm[20] >> 64, 0)
            m = machine(mod, k={3: 0b110}, zmm={20: pack64(IDX), 21: pack64(T1), 4: pack64(T2)})
            m.step(dec(mod, [98,226,213,67,126,228]))
            self.assertEqual((m.zmm[20] >> 64) & ((1 << 64) - 1), T2[1])
            self.assertEqual((m.zmm[20] >> 128) & ((1 << 64) - 1), T2[7])
if __name__ == "__main__": unittest.main()
