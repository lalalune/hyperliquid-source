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
def model(src):
    out = 0
    for i, v in enumerate(src):
        if v & 0x80: out |= 1 << i
    return out
SRC = [0x80 if i % 3 == 0 else 0x7F if i % 3 == 1 else 0xFF for i in range(64)]
SRCB = [0x81 if i % 2 else 0x01 for i in range(64)]
class Reg512SrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b in [([98,178,126,72,41,209], 2, 17), ([98,178,126,72,41,200], 1, 16), ([98,146,126,72,41,255], 7, 31), ([98,178,126,72,41,220], 3, 20), ([98,146,126,72,41,232], 5, 24), ([98,178,126,72,41,229], 4, 21), ([98,178,126,72,41,243], 6, 19), ([98,178,126,72,41,214], 2, 22), ([98,178,126,72,41,201], 1, 17), ([98,146,126,72,41,237], 5, 29), ([98,178,126,72,41,248], 7, 16), ([98,146,126,72,41,244], 6, 28)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovb2m", ("k", a), ("x", b), 64, 0, 6))
                base = [98,178,126,72,41,209]
                bad = []
                for idx, val in [(1,242),(1,18),(1,162),(1,179),(1,177),(1,182),(1,186),(2,127),(2,125),(2,124),(2,254),(2,118),(2,122),(3,73),(3,79),(3,200),(3,40),(3,8),(3,88),(3,64),(3,104),(4,40),(4,42),(4,80),(5,81),(5,145),(5,17),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in [SRC, SRCB, [0x80] * 64, [0x7F] * 64, [0x00] * 64, [0xFF] * 64, [0x80] + [0] * 63, [0] * 63 + [0x80], [(i * 37 + 11) & 0xFF for i in range(64)]]:
                    m = machine(mod, k={2: (1 << 64) - 1}, zmm={17: pack_b(src)})
                    m.step(dec(mod, [98,178,126,72,41,209]))
                    self.assertEqual(m.k[2], model(src), src[:4])
                m = machine(mod, k={7: 0}, zmm={31: pack_b(SRCB)})
                m.step(dec(mod, [98,146,126,72,41,255])); self.assertEqual(m.k[7], model(SRCB))
                m = machine(mod, k={1: (1 << 64) - 1}, zmm={16: pack_b(SRC)})
                m.step(dec(mod, [98,178,126,72,41,200])); self.assertEqual(m.k[1], model(SRC))
                m = machine(mod, k={3: 0}, zmm={20: pack_b(SRCB)})
                m.step(dec(mod, [98,178,126,72,41,220])); self.assertEqual(m.k[3], model(SRCB))
                m = machine(mod, k={5: 0}, zmm={29: pack_b(SRC)})
                m.step(dec(mod, [98,146,126,72,41,237])); self.assertEqual(m.k[5], model(SRC))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={17: pack_b([0x80] * 64)})
            m.step(dec(mod, [98,178,126,72,41,209])); self.assertEqual(m.k[2], (1 << 64) - 1)
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={17: pack_b([0x7F] * 64)})
            m.step(dec(mod, [98,178,126,72,41,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: 0}, zmm={17: pack_b(SRCB)})
            m.step(dec(mod, [98,178,126,72,41,209])); self.assertEqual(m.k[2], 0xAAAAAAAAAAAAAAAA)
            m = machine(mod, k={2: 0}, zmm={17: pack_b([0x80, 0x7F, 0xFF, 0x00] + [0] * 60)})
            m.step(dec(mod, [98,178,126,72,41,209])); self.assertEqual(m.k[2], 0b0101)
            m = machine(mod, k={2: 0}, zmm={17: pack_b([0] * 63 + [0x80])})
            m.step(dec(mod, [98,178,126,72,41,209])); self.assertEqual(m.k[2], 1 << 63)
if __name__ == "__main__": unittest.main()
