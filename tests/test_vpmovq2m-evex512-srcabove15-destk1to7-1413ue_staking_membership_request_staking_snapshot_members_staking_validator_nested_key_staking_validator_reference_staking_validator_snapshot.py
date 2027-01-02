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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
def model(vals):
    return sum(((v >> 63) & 1) << i for i, v in enumerate(vals))
MSB = 1 << 63
ALLMSB = [MSB | i for i in range(8)]
SRC = [MSB, 0x7FFFFFFFFFFFFFFF, MSB | 0x1234, 0, 0xFFFFFFFFFFFFFFFF, 1, MSB | 0x7FFFFFFFFFFFFFFF, 0x4000000000000000]
SRCB = [0, MSB, 0, MSB, 0, MSB, 0, MSB]
class Evex512SrcAbove15DestK(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b in [([98,178,254,72,57,200], 1, 16), ([98,178,254,72,57,209], 2, 17), ([98,146,254,72,57,255], 7, 31), ([98,178,254,72,57,220], 3, 20), ([98,146,254,72,57,237], 5, 29), ([98,146,254,72,57,200], 1, 24), ([98,178,254,72,57,229], 4, 21), ([98,178,254,72,57,243], 6, 19), ([98,178,254,72,57,214], 2, 22), ([98,178,254,72,57,248], 7, 16), ([98,146,254,72,57,217], 3, 25), ([98,146,254,72,57,228], 4, 28)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovq2m", ("k", a), ("x", b), 4, 0, 6))
                base = [98,178,254,72,57,209]
                bad = []
                for idx, val in [(1,50),(1,242),(1,179),(1,177),(1,162),(1,186),(1,182),(2,253),(2,255),(2,252),(2,126),(2,246),(2,238),(2,190),(3,200),(3,8),(3,40),(3,104),(3,88),(3,64),(3,73),(3,79),(4,56),(4,58),(4,0),(5,81),(5,145),(5,17),(5,193)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for vals in [SRC, SRCB, ALLMSB, [0] * 8, [0xFFFFFFFFFFFFFFFF] * 8, [0x7FFFFFFFFFFFFFFF] * 8, [MSB] + [0] * 7, [0] * 7 + [MSB]]:
                    m = machine(mod, k={2: 0xFFFFFFFFFFFFFFFF}, zmm={17: pack_q(vals)})
                    m.step(dec(mod, [98,178,254,72,57,209]))
                    self.assertEqual(m.k[2], model(vals), vals)
                    self.assertEqual(m.zmm[17], pack_q(vals))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack_q(SRC)})
                m.step(dec(mod, [98,146,254,72,57,255])); self.assertEqual(m.k[7], model(SRC))
                m = machine(mod, zmm={16: pack_q(SRCB)})
                m.step(dec(mod, [98,178,254,72,57,200])); self.assertEqual(m.k[1], 0xAA)
                m = machine(mod, zmm={24: pack_q(SRC)})
                m.step(dec(mod, [98,146,254,72,57,200])); self.assertEqual(m.k[1], model(SRC))
                m = machine(mod, zmm={29: pack_q(ALLMSB)})
                m.step(dec(mod, [98,146,254,72,57,237])); self.assertEqual(m.k[5], 0xFF)
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFFFFFFFFFFFFFF}, zmm={17: pack_q(SRC)})
            m.step(dec(mod, [98,178,254,72,57,209])); self.assertEqual(m.k[2], 0b01010101)
            m = machine(mod, zmm={17: pack_q(ALLMSB)})
            m.step(dec(mod, [98,178,254,72,57,209])); self.assertEqual(m.k[2], 0xFF)
            m = machine(mod, k={2: 0xFF}, zmm={17: pack_q([0x7FFFFFFFFFFFFFFF] * 8)})
            m.step(dec(mod, [98,178,254,72,57,209])); self.assertEqual(m.k[2], 0)
            m = machine(mod, zmm={17: pack_q(SRCB)})
            m.step(dec(mod, [98,178,254,72,57,209])); self.assertEqual(m.k[2], 0xAA)
            m = machine(mod, zmm={17: pack_q([MSB] + [0] * 7)})
            m.step(dec(mod, [98,178,254,72,57,209])); self.assertEqual(m.k[2], 0x01)
            m = machine(mod, zmm={17: pack_q([0] * 7 + [MSB])})
            m.step(dec(mod, [98,178,254,72,57,209])); self.assertEqual(m.k[2], 0x80)
            # bit 62 alone never sets a mask bit; bit 63 alone always does
            m = machine(mod, zmm={17: pack_q([1 << 62] * 8)})
            m.step(dec(mod, [98,178,254,72,57,209])); self.assertEqual(m.k[2], 0)
if __name__ == "__main__": unittest.main()
