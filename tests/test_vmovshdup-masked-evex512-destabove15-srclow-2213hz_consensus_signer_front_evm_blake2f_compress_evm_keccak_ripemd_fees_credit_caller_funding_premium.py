import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import consensus_signer_front_115  # noqa: E402
import evm_blake2f_compress115  # noqa: E402
import evm_keccak_ripemd_115  # noqa: E402
import fees_credit_caller_115  # noqa: E402
import funding_premium115  # noqa: E402
MODULES = [consensus_signer_front_115, evm_blake2f_compress115, evm_keccak_ripemd_115, fees_credit_caller_115, funding_premium115]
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
SRC = [0x10000000 + i for i in range(16)]
OLD = [0xA0000000 + i for i in range(16)]
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= v << (32 * i)
    return out
def model(mask, z):
    return pack([SRC[i | 1] if mask >> i & 1 else (0 if z else OLD[i]) for i in range(16)])
ALL = (1 << 16) - 1
class MaskedReg512DestAbove15SrcLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,126,75,22,228],20,('x',4),3),([98,225,126,203,22,228],20,('x',4),11),([98,225,126,73,22,192],16,('x',0),1),([98,65,126,207,22,255],31,('x',15),15),([98,65,126,77,22,201],25,('x',9),5),([98,193,126,74,22,214],18,('x',14),2),([98,193,126,78,22,251],23,('x',11),6),([98,97,126,76,22,218],27,('x',2),4),([98,225,126,75,22,207],17,('x',7),3),([98,65,126,73,22,240],30,('x',8),1),([98,193,126,79,22,221],19,('x',13),7),([98,97,126,202,22,229],28,('x',5),10)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmovshdup", ("x", a), b, 64, cc, 6))
                base = [98,225,126,75,22,228]
                bad = []
                for idx, val in [(1,161),(1,241),(1,226),(1,224),(1,227),(1,233),(2,254),(2,122),(2,124),(2,125),(2,127),(3,72),(3,43),(3,11),(3,107),(3,91),(3,67),(4,18),(4,23),(4,0),(5,100),(5,36),(5,164)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, 0x8001, 0x0F0F, 0xF0F0, 1, 1 << 15, 0x1234]:
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 4: pack(SRC)})
                    m.step(dec(mod, [98,225,126,75,22,228]))
                    self.assertEqual(m.zmm[20], model(mask, 0), hex(mask))
                    self.assertEqual(m.xmm[20], model(mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={3: mask}, zmm={20: pack(OLD), 4: pack(SRC)})
                    m.step(dec(mod, [98,225,126,203,22,228]))
                    self.assertEqual(m.zmm[20], model(mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(SRC)})
                m.step(dec(mod, [98,65,126,207,22,255])); self.assertEqual(m.zmm[31], model(ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={30: pack(OLD), 8: pack(SRC)})
                m.step(dec(mod, [98,65,126,73,22,240])); self.assertEqual(m.zmm[30], model(0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={25: pack(OLD), 9: pack(SRC)})
                m.step(dec(mod, [98,65,126,77,22,201])); self.assertEqual(m.zmm[25], model(0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: ALL}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98,225,126,75,22,228]))
            lanes = [(m.zmm[20] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [SRC[i | 1] for i in range(16)])
            self.assertEqual(lanes[0], SRC[1]); self.assertEqual(lanes[14], SRC[15])
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98,225,126,75,22,228])); self.assertEqual(m.zmm[20], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={20: pack(OLD), 4: pack(SRC)})
            m.step(dec(mod, [98,225,126,203,22,228])); self.assertEqual(m.zmm[20], 0)
if __name__ == "__main__": unittest.main()
