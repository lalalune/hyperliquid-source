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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
S1 = [32768, 32767, 1, 65535, 32769, 0, 32767, 32768, 32768, 32767, 1, 65535, 32769, 0, 32767, 32768, 32768, 32767, 1, 65535, 32769, 0, 32767, 32768, 32768, 32767, 1, 65535, 32769, 0, 32767, 32768]
S2 = [1, 65535, 32768, 32767, 0, 32768, 65535, 0, 1, 65535, 32768, 32767, 0, 32768, 65535, 0, 1, 65535, 32768, 32767, 0, 32768, 65535, 0, 1, 65535, 32768, 32767, 0, 32768, 65535, 0]
OLDK = (1 << 64) - 1
def model(vals):
    return sum(((v >> 15) & 1) << i for i, v in enumerate(vals))
class Unmasked512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, size in [([98, 178, 254, 72, 41, 209], 2, 17, 6), ([98, 146, 254, 72, 41, 255], 7, 31, 6), ([98, 178, 254, 72, 41, 192], 0, 16, 6), ([98, 146, 254, 72, 41, 216], 3, 24, 6), ([98, 178, 254, 72, 41, 204], 1, 20, 6), ([98, 146, 254, 72, 41, 233], 5, 25, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.size), ("vpmovw2m", ("k", a), ("x", b), 64, size))
                base = [98, 178, 254, 72, 41, 209]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 50), (1, 162), (1, 186), (1, 182), (2, 126), (2, 250), (2, 252), (2, 253), (2, 255), (2, 134), (3, 8), (3, 40), (3, 104), (3, 73), (3, 200), (3, 88), (3, 64), (4, 40), (4, 42), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, k={2: OLDK}, zmm={17: packw(S1)})
                m.step(dec(mod, [98, 178, 254, 72, 41, 209]))
                self.assertEqual(m.k[2], model(S1))
                m = machine(mod, k={7: OLDK}, zmm={31: packw(S2)})
                m.step(dec(mod, [98, 146, 254, 72, 41, 255]))
                self.assertEqual(m.k[7], model(S2))
                m = machine(mod, k={0: OLDK}, zmm={16: 0})
                m.step(dec(mod, [98, 178, 254, 72, 41, 192]))
                self.assertEqual(m.k[0], 0)
                m = machine(mod, k={3: 0}, zmm={24: (1 << 512) - 1})
                m.step(dec(mod, [98, 146, 254, 72, 41, 216]))
                self.assertEqual(m.k[3], (1 << 32) - 1)
                m = machine(mod, k={5: OLDK}, zmm={25: packw(S2)})
                m.step(dec(mod, [98, 146, 254, 72, 41, 233]))
                self.assertEqual(m.k[5], model(S2))
    def test_anchors(self):
        for mod in MODULES:
            # sign-bit only: 0x7fff lanes clear, 0x8000 set, across all 32 words
            m = machine(mod, k={2: OLDK}, zmm={17: packw([0x7FFF, 0x8000] * 16)})
            m.step(dec(mod, [98, 178, 254, 72, 41, 209]))
            self.assertEqual(m.k[2], 0xAAAAAAAA)
            # lone top word sign bit sets only bit 31, rest of k zeroed
            m = machine(mod, k={2: OLDK}, zmm={17: packw([0] * 31 + [0x8000])})
            m.step(dec(mod, [98, 178, 254, 72, 41, 209]))
            self.assertEqual(m.k[2], 1 << 31)
            # low bits never set mask bits
            m = machine(mod, k={2: OLDK}, zmm={17: packw([0x7FFF] * 32)})
            m.step(dec(mod, [98, 178, 254, 72, 41, 209]))
            self.assertEqual(m.k[2], 0)
if __name__ == "__main__": unittest.main()
