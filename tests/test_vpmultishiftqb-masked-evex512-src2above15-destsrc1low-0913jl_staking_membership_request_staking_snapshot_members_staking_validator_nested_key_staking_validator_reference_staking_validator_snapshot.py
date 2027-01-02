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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
OLD = [0xA000000000000000 + i for i in range(8)]
DATA = [0x0123456789ABCDEF, 0xFEDCBA9876543210, 0x8000000000000001, 0xAAAAAAAAAAAAAAAA,
        0x5555555555555555, 0xFF00FF00FF00FF00, 0x1234567890ABCDEF, 0xDEADBEEFCAFEBABE]
CTRL_BYTES = [[0, 4, 8, 63, 64, 127, 255, 128],
              [7, 15, 23, 31, 39, 47, 55, 63],
              [1, 2, 3, 5, 9, 17, 33, 65],
              [56, 48, 40, 32, 24, 16, 8, 0],
              [63, 62, 61, 60, 59, 58, 57, 56],
              [200, 100, 50, 25, 12, 6, 3, 1],
              [0, 0, 0, 0, 0, 0, 0, 0],
              [63, 63, 63, 63, 63, 63, 63, 63]]
def ctrl_q(bs):
    out = 0
    for j, b in enumerate(bs): out |= (b & 0xFF) << (8 * j)
    return out
CTRL = [ctrl_q(bs) for bs in CTRL_BYTES]
CTRL2 = [ctrl_q(list(reversed(bs))) for bs in CTRL_BYTES]
def model(old, ctrl, data, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            val = 0
            for j in range(8):
                shift = ((ctrl[lane] >> (8 * j)) & 0xFF) & 63
                val |= ((data[lane] >> shift) & 0xFF) << (8 * j)
            out.append(val)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512Src2Above15DestSrc1Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98,178,229,74,131,209],2,('x',17),50),([98,178,229,202,131,209],2,('x',17),58),([98,18,253,207,131,255],15,('x',31),15),([98,178,133,73,131,192],0,('x',16),241),([98,50,213,75,131,204],9,('x',20),83),([98,18,141,205,131,197],8,('x',29),237),([98,178,245,78,131,251],7,('x',19),22),([98,178,173,76,131,221],3,('x',21),164),([98,50,205,74,131,230],12,('x',22),98),([98,178,237,73,131,201],1,('x',17),33),([98,146,189,73,131,232],5,('x',24),129),([98,50,197,79,131,208],10,('x',16),119)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmultishiftqb", ("x", a), b, 8, cc, 6))
                base = [98,178,229,74,131,209]
                bad = []
                for idx, val in [(1,242),(1,162),(1,177),(1,179),(1,176),(2,101),(2,228),(2,230),(2,231),(2,225),(3,72),(3,10),(3,42),(3,106),(3,90),(3,66),(4,126),(4,125),(4,0),(5,17),(5,81),(5,145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(CTRL), 17: pack(DATA)})
                    m.step(dec(mod, [98,178,229,74,131,209]))
                    self.assertEqual(m.zmm[2], model(OLD, CTRL, DATA, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(OLD, CTRL, DATA, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 3: pack(CTRL), 17: pack(DATA)})
                    m.step(dec(mod, [98,178,229,202,131,209]))
                    self.assertEqual(m.zmm[2], model(OLD, CTRL, DATA, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 0: pack(CTRL2), 31: pack(DATA)})
                m.step(dec(mod, [98,18,253,207,131,255])); self.assertEqual(m.zmm[15], model(OLD, CTRL2, DATA, 0xFF, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 15: pack(CTRL), 16: pack(DATA)})
                m.step(dec(mod, [98,178,133,73,131,192])); self.assertEqual(m.zmm[0], model(OLD, CTRL, DATA, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 5: pack(CTRL2), 20: pack(DATA)})
                m.step(dec(mod, [98,50,213,75,131,204])); self.assertEqual(m.zmm[9], model(OLD, CTRL2, DATA, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={8: pack(OLD), 14: pack(CTRL), 29: pack(DATA)})
                m.step(dec(mod, [98,18,141,205,131,197])); self.assertEqual(m.zmm[8], model(OLD, CTRL, DATA, 0xFF, 1))
                # dest aliases shift-control source (zmm3 holds both old dest and control)
                m = machine(mod, k={2: 0xFF}, zmm={3: pack(CTRL), 17: pack(DATA)})
                m.step(dec(mod, [98,178,229,74,131,217])); self.assertEqual(m.zmm[3], model(CTRL, CTRL, DATA, 0xFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 3: pack(CTRL), 17: pack(DATA)})
            m.step(dec(mod, [98,178,229,74,131,209]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            # lane0: data 0x0123456789ABCDEF, shifts [0,4,8,63,64,127,255,128]
            # (&63 -> [0,4,8,63,0,63,63,0]) gives bytes EF DE CD 00 EF 00 00 EF
            self.assertEqual(lanes[0], 0xEF0000EF00CDDEEF)
            self.assertEqual(lanes[1], 0x01FDB97530ECA864)
            # all-zero control lane extracts low byte into every byte
            self.assertEqual(lanes[6], 0xEFEFEFEFEFEFEFEF)
            # all-63 control lane extracts bit63 into every byte
            self.assertEqual(lanes[7], 0x0101010101010101)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(CTRL), 17: pack(DATA)})
            m.step(dec(mod, [98,178,229,74,131,209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 3: pack(CTRL), 17: pack(DATA)})
            m.step(dec(mod, [98,178,229,202,131,209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 3: pack(CTRL), 17: pack(DATA)})
            m.step(dec(mod, [98,178,229,74,131,209]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 0x0101010101010101)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
