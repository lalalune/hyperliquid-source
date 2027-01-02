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
def pack_w(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC = [0x8000 if i % 3 == 0 else (0x7FFF if i % 3 == 1 else 0xFFFF) for i in range(32)]
SRCB = [0x8001 if i % 2 else 0x00FF for i in range(32)]
def model(src):
    out = 0
    for lane in range(32):
        if (src[lane] >> 15) & 1: out |= 1 << lane
    return out
ALL = 0xFFFFFFFF
class Reg512SrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b in [([98,178,254,72,41,209], 2, ('x', 17)), ([98,178,254,72,41,200], 1, ('x', 16)), ([98,146,254,72,41,255], 7, ('x', 31)), ([98,178,254,72,41,220], 3, ('x', 20)), ([98,146,254,72,41,237], 5, ('x', 29)), ([98,178,254,72,41,243], 6, ('x', 19)), ([98,178,254,72,41,229], 4, ('x', 21)), ([98,178,254,72,41,214], 2, ('x', 22)), ([98,146,254,72,41,200], 1, ('x', 24)), ([98,178,254,72,41,248], 7, ('x', 16)), ([98,178,254,72,41,201], 1, ('x', 17)), ([98,146,254,72,41,232], 5, ('x', 24))]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovw2m", ("k", a), b, 4, None, 6))
                base = [98,178,254,72,41,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,179),(1,177),(1,176),(1,50),(2,126),(2,255),(2,252),(2,250),(2,238),(3,73),(3,79),(3,200),(3,8),(3,40),(3,88),(3,64),(4,40),(4,42),(4,0),(5,81),(5,145),(5,17),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for src in [SRC, SRCB, [0xFFFF] * 32, [0x0000] * 32, [0x7FFF] * 32, [0x8000] * 32, [0x0001] * 32]:
                    m = machine(mod, k={2: ALL, 3: 0x12345678}, zmm={17: pack_w(src)})
                    m.step(dec(mod, [98,178,254,72,41,209]))
                    self.assertEqual(m.k[2], model(src), src[:4])
                    self.assertEqual(m.k[3], 0x12345678)
                    self.assertEqual(m.zmm[17], pack_w(src))
                m = machine(mod, k={7: 0}, zmm={31: pack_w(SRCB)})
                m.step(dec(mod, [98,146,254,72,41,255])); self.assertEqual(m.k[7], model(SRCB))
                m = machine(mod, k={1: ALL}, zmm={16: pack_w(SRC)})
                m.step(dec(mod, [98,178,254,72,41,200])); self.assertEqual(m.k[1], model(SRC))
                m = machine(mod, k={3: ALL}, zmm={20: pack_w(SRCB)})
                m.step(dec(mod, [98,178,254,72,41,220])); self.assertEqual(m.k[3], model(SRCB))
                m = machine(mod, k={5: 0}, zmm={29: pack_w(SRC)})
                m.step(dec(mod, [98,146,254,72,41,237])); self.assertEqual(m.k[5], model(SRC))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={17: pack_w([0xFFFF] * 32)})
            m.step(dec(mod, [98,178,254,72,41,209])); self.assertEqual(m.k[2], ALL)
            m = machine(mod, k={2: ALL}, zmm={17: pack_w([0x7FFF] * 32)})
            m.step(dec(mod, [98,178,254,72,41,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: ALL}, zmm={17: pack_w([0x0001] * 32)})
            m.step(dec(mod, [98,178,254,72,41,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: 0}, zmm={17: pack_w(SRCB)})
            m.step(dec(mod, [98,178,254,72,41,209])); self.assertEqual(m.k[2], 0xAAAAAAAA)
            ext = [0x8000, 0x7FFF, 0xFFFF, 0x0000, 0x8001, 0x00FF] + [0x0000] * 25 + [0x8000]
            m = machine(mod, k={2: 0}, zmm={17: pack_w(ext)})
            m.step(dec(mod, [98,178,254,72,41,209])); self.assertEqual(m.k[2], 0x80000015)
            m = machine(mod, k={2: ALL}, zmm={17: pack_w(SRC)})
            m.step(dec(mod, [98,178,254,72,41,209])); self.assertEqual(m.k[2], model(SRC))
if __name__ == "__main__": unittest.main()
