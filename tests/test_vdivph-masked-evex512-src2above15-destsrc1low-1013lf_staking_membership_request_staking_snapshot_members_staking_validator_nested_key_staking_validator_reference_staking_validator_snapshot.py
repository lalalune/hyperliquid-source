import struct, sys, unittest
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
def pack_words(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def hbits(v):
    return struct.unpack("<H", struct.pack("<e", v))[0]
def hval(bits):
    return struct.unpack("<e", struct.pack("<H", bits))[0]
SRC1F = [6.0, 1.0, -8.0, 0.0, 100.0, -0.5, 3.25, 1024.0, 0.001, -77.5, 42.0, 9.0, -1.5, 2048.0, 0.25, -0.125] + [float(i * 3 - 20) for i in range(16)]
SRC2F = [2.0, 3.0, 2.0, 5.0, -4.0, 0.25, 0.5, -32.0, 2.0, 2.5, -7.0, 0.75, -0.5, 64.0, 8.0, -16.0] + [float((i % 7) + 1) * (1 if i % 2 else -1) for i in range(16)]
SRC1 = [hbits(v) for v in SRC1F]
SRC2 = [hbits(v) for v in SRC2F]
SRC2B = [hbits(v) for v in [float((i % 5) + 1) for i in range(32)]]
OLD = [(i * 0x0501 + 7) & 0xFFFF for i in range(32)]
def hdiv(a, b):
    try:
        return hbits(hval(a) / hval(b))
    except OverflowError:
        return ((a ^ b) & 0x8000) | 0x7C00
def model(src2, src1, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(hdiv(src1[lane], src2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack_words(out)
ALL = (1 << 32) - 1
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,181,100,74,94,209], 2, ('x', 17), 50), ([98,181,100,202,94,209], 2, ('x', 17), 58), ([98,21,124,207,94,255], 15, ('x', 31), 15), ([98,181,4,73,94,192], 0, ('x', 16), 241), ([98,53,84,75,94,204], 9, ('x', 20), 83), ([98,21,12,205,94,197], 8, ('x', 29), 237), ([98,181,116,78,94,251], 7, ('x', 19), 22), ([98,181,44,76,94,221], 3, ('x', 21), 164), ([98,53,76,74,94,230], 12, ('x', 22), 98), ([98,181,108,73,94,201], 1, ('x', 17), 33), ([98,149,60,73,94,232], 5, ('x', 24), 129), ([98,53,68,79,94,208], 10, ('x', 16), 119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vdivph", ("x", a), b, 2, cc, 6))
                base = [98,181,100,74,94,209]
                bad = []
                for idx, val in [(1,245),(1,165),(1,180),(1,177),(1,189),(2,228),(2,96),(2,101),(2,102),(3,10),(3,26),(3,90),(3,66),(3,72),(4,93),(4,95),(4,88),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAAAAAA, 0x55555555, (1 << 31) | 1, 0xFF, 0xFF << 24, 0xFF00FF00]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
                    m.step(dec(mod, [98,181,100,74,94,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC2, SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
                    m.step(dec(mod, [98,181,100,202,94,209]))
                    self.assertEqual(m.zmm[2], model(SRC2, SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={15: pack_words(OLD), 0: pack_words(SRC1), 31: pack_words(SRC2B)})
                m.step(dec(mod, [98,21,124,207,94,255])); self.assertEqual(m.zmm[15], model(SRC2B, SRC1, OLD, ALL, 1))
                m = machine(mod, k={1: 0x55555555}, zmm={0: pack_words(OLD), 15: pack_words(SRC1), 16: pack_words(SRC2)})
                m.step(dec(mod, [98,181,4,73,94,192])); self.assertEqual(m.zmm[0], model(SRC2, SRC1, OLD, 0x55555555, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack_words(OLD), 5: pack_words(SRC1), 20: pack_words(SRC2B)})
                m.step(dec(mod, [98,53,84,75,94,204])); self.assertEqual(m.zmm[9], model(SRC2B, SRC1, OLD, 0xAAAAAAAA, 0))
                m = machine(mod, k={5: ALL}, zmm={8: pack_words(OLD), 14: pack_words(SRC1), 29: pack_words(SRC2)})
                m.step(dec(mod, [98,21,12,205,94,197])); self.assertEqual(m.zmm[8], model(SRC2, SRC1, OLD, ALL, 1))
                # dest aliases first source (zmm3): read before write, merge keeps old (=src1) lanes
                m = machine(mod, k={2: ALL}, zmm={3: pack_words(SRC1), 17: pack_words(SRC2)})
                m.step(dec(mod, [98,181,100,74,94,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAAAAAA}, zmm={3: pack_words(SRC1), 17: pack_words(SRC2)})
                m.step(dec(mod, [98,181,100,74,94,217])); self.assertEqual(m.zmm[3], model(SRC2, SRC1, SRC1, 0xAAAAAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,181,100,74,94,209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes[0], hbits(3.0))   # 6/2
            self.assertEqual(lanes[1], 0x3555)       # 1/3 rounded to f16
            self.assertEqual(lanes[2], hbits(-4.0))  # -8/2
            self.assertEqual(lanes[3], 0)            # 0/5
            self.assertEqual(lanes[4], hbits(-25.0)) # 100/-4
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,181,100,74,94,209])); self.assertEqual(m.zmm[2], pack_words(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,181,100,202,94,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 1 << 31}, zmm={2: pack_words(OLD), 3: pack_words(SRC1), 17: pack_words(SRC2)})
            m.step(dec(mod, [98,181,100,74,94,209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, hdiv(SRC1[31], SRC2[31]))
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack_words(OLD) & ((1 << 496) - 1))
            # overflow to infinity: 60000 / 0.5
            big1 = [hbits(60000.0)] + SRC1[1:]; big2 = [hbits(0.5)] + SRC2[1:]
            m = machine(mod, k={2: 1}, zmm={2: pack_words(OLD), 3: pack_words(big1), 17: pack_words(big2)})
            m.step(dec(mod, [98,181,100,74,94,209])); self.assertEqual(m.zmm[2] & 0xFFFF, 0x7C00)
if __name__ == "__main__": unittest.main()
