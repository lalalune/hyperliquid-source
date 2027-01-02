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
def model(src):
    out = 0
    for lane in range(16):
        if src[lane] >> 31 & 1: out |= 1 << lane
    return out
SRC = [0x80000000 if i % 3 else 0x7FFFFFFF for i in range(16)]
SRCB = [0xFFFFFFFF if i % 2 else 0x00000000 for i in range(16)]
SRCC = [0x80000001, 0x7FFFFFFE, 0xFFFFFFFF, 0x00000000] + [0x12345678] * 12
class MaskDest512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b in [([98,178,126,72,57,209], 2, 17), ([98,146,126,72,57,255], 7, 31), ([98,178,126,72,57,200], 1, 16), ([98,178,126,72,57,220], 3, 20), ([98,146,126,72,57,237], 5, 29), ([98,178,126,72,57,243], 6, 19), ([98,178,126,72,57,229], 4, 21), ([98,178,126,72,57,214], 2, 22), ([98,146,126,72,57,200], 1, 24), ([98,178,126,72,57,248], 7, 16), ([98,146,126,72,57,228], 4, 28), ([98,178,126,72,57,218], 3, 18)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovd2m", ("k", a), ("x", b), 4, a, 6))
                base = [98,178,126,72,57,209]
                bad = []
                for idx, val in [(1,50),(1,242),(1,162),(1,179),(1,176),(1,186),(2,254),(2,125),(2,127),(2,118),(2,122),(3,73),(3,200),(3,8),(3,40),(3,88),(3,64),(3,79),(4,41),(4,56),(4,58),(5,193),(5,145),(5,81),(5,17)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in [SRC, SRCB, SRCC, [0] * 16, [0xFFFFFFFF] * 16, [0x80000000] * 16, [0x7FFFFFFF] * 16]:
                    m = machine(mod, k={2: 0xFFFFFFFFFFFFFFFF, 3: 0x1234}, zmm={17: pack_d(src)})
                    m.step(dec(mod, [98,178,126,72,57,209]))
                    self.assertEqual(m.k[2], model(src))
                    self.assertEqual(m.k[3], 0x1234)
                    self.assertEqual(m.zmm[17], pack_d(src))
                m = machine(mod, k={7: 0xFFFF}, zmm={31: pack_d(SRCB)})
                m.step(dec(mod, [98,146,126,72,57,255])); self.assertEqual(m.k[7], model(SRCB))
                m = machine(mod, zmm={16: pack_d(SRC)})
                m.step(dec(mod, [98,178,126,72,57,200])); self.assertEqual(m.k[1], model(SRC))
                m = machine(mod, zmm={20: pack_d(SRCC)})
                m.step(dec(mod, [98,178,126,72,57,220])); self.assertEqual(m.k[3], model(SRCC))
                m = machine(mod, zmm={29: pack_d(SRC)})
                m.step(dec(mod, [98,146,126,72,57,237])); self.assertEqual(m.k[5], model(SRC))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={17: pack_d([0xFFFFFFFF] * 16)})
            m.step(dec(mod, [98,178,126,72,57,209])); self.assertEqual(m.k[2], 0xFFFF)
            m = machine(mod, k={2: 0xFFFF}, zmm={17: pack_d([0] * 16)})
            m.step(dec(mod, [98,178,126,72,57,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, zmm={17: pack_d(SRCB)})
            m.step(dec(mod, [98,178,126,72,57,209])); self.assertEqual(m.k[2], 0xAAAA)
            # per-dword extremes: 0x80000001->1, 0x7FFFFFFE->0, 0xFFFFFFFF->1, 0x00000000->0
            m = machine(mod, zmm={17: pack_d(SRCC)})
            m.step(dec(mod, [98,178,126,72,57,209])); self.assertEqual(m.k[2] & 0xF, 0b0101)
            only = [0] * 16; only[0] = 0x80000000; only[15] = 0x80000000
            m = machine(mod, zmm={17: pack_d(only)})
            m.step(dec(mod, [98,178,126,72,57,209])); self.assertEqual(m.k[2], 0x8001)
if __name__ == "__main__": unittest.main()
