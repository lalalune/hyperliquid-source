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
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
SRC1 = [0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888, 0x99999999, 0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD, 0xEEEEEEEE, 0xFFFFFFFF, 0x00000000]
SRC1B = list(reversed(SRC1))
SRC2 = [0xA0A0A0A0, 0xB1B1B1B1, 0xC2C2C2C2, 0xD3D3D3D3, 0xE4E4E4E4, 0xF5F5F5F5, 0x06060606, 0x17171717, 0x28282828, 0x39393939, 0x4A4A4A4A, 0x5B5B5B5B, 0x6C6C6C6C, 0x7D7D7D7D, 0x8E8E8E8E, 0x9F9F9F9F]
OLD = [0xDEAD0000 + i for i in range(16)]
def model(a, b, old, mask, z):
    out = [0] * 16
    for lane128 in range(4):
        for i in range(2):
            out[4 * lane128 + 2 * i] = a[4 * lane128 + i]
            out[4 * lane128 + 2 * i + 1] = b[4 * lane128 + i]
    for lane in range(16):
        if not (mask >> lane) & 1:
            out[lane] = 0 if z else old[lane]
    return pack(out)
ALL = (1 << 16) - 1
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,225,93,66,98,204],17,('x',4),322),([98,225,93,194,98,204],17,('x',4),330),([98,225,125,65,98,192],16,('x',0),257),([98,65,5,199,98,255],31,('x',15),511),([98,65,21,69,98,193],24,('x',9),469),([98,225,117,67,98,226],20,('x',2),275),([98,193,53,196,98,211],18,('x',11),412),([98,225,109,70,98,255],23,('x',7),294),([98,65,77,193,98,230],28,('x',14),361),([98,193,13,71,98,216],19,('x',8),487),([98,97,85,194,98,211],26,('x',3),346),([98,65,37,69,98,244],30,('x',12),437)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpunpckldq", ("x", a), b, 16, cc, 6))
                base = [98,225,93,66,98,204]
                bad = []
                for idx, val in [(1,241),(1,161),(1,226),(1,224),(1,227),(2,221),(2,89),(2,92),(2,94),(2,95),(3,2),(3,34),(3,98),(3,82),(3,74),(3,64),(4,0),(4,255),(4,224),(5,76),(5,12),(5,140)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF3] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAAAA, 0x5555, (1 << 15) | 1, 0xFF, 0xFF00, 0x3C3C, 0x8001]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,93,66,98,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [98,225,93,194,98,204]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: ALL}, zmm={31: pack(OLD), 15: pack(SRC2)})
                m.step(dec(mod, [98,65,5,199,98,255])); self.assertEqual(m.zmm[31], model(OLD, SRC2, OLD, ALL, 1))
                m = machine(mod, k={1: 0x5555}, zmm={16: pack(OLD), 0: pack(SRC2)})
                m.step(dec(mod, [98,225,125,65,98,192])); self.assertEqual(m.zmm[16], model(OLD, SRC2, OLD, 0x5555, 0))
                m = machine(mod, k={5: 0xAAAA}, zmm={24: pack(OLD), 29: pack(SRC1B), 9: pack(SRC2)})
                m.step(dec(mod, [98,65,21,69,98,193])); self.assertEqual(m.zmm[24], model(SRC1B, SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={4: ALL}, zmm={18: pack(OLD), 25: pack(SRC1), 11: pack(SRC2)})
                m.step(dec(mod, [98,193,53,196,98,211])); self.assertEqual(m.zmm[18], model(SRC1, SRC2, OLD, ALL, 1))
                m = machine(mod, k={2: ALL}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,117,66,98,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, ALL, 0))
                m = machine(mod, k={2: 0xAAAA}, zmm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [98,225,117,66,98,204])); self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAAAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: ALL}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66,98,204]))
            lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(16)]
            self.assertEqual(lanes, [SRC1[0], SRC2[0], SRC1[1], SRC2[1], SRC1[4], SRC2[4], SRC1[5], SRC2[5], SRC1[8], SRC2[8], SRC1[9], SRC2[9], SRC1[12], SRC2[12], SRC1[13], SRC2[13]])
            self.assertNotIn(SRC1[2], lanes); self.assertNotIn(SRC2[3], lanes)
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66,98,204])); self.assertEqual(m.zmm[17], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,194,98,204])); self.assertEqual(m.zmm[17], 0)
            m = machine(mod, k={2: 1 << 15}, zmm={17: pack(OLD), 20: pack(SRC1), 4: pack(SRC2)})
            m.step(dec(mod, [98,225,93,66,98,204]))
            self.assertEqual((m.zmm[17] >> 480) & 0xFFFFFFFF, SRC2[13])
            self.assertEqual(m.zmm[17] & ((1 << 480) - 1), pack(OLD) & ((1 << 480) - 1))
if __name__ == "__main__": unittest.main()
