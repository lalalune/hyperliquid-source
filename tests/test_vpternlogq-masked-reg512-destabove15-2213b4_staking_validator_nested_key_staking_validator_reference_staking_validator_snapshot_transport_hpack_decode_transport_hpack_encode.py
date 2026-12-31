import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]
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
S1 = [11400714819323198485, 4436671094153332249, 15919371442693017629, 8955327717523151393, 1991283992353285157, 13473984340892970537, 6509940615723104301, 17992640964262789681]
S2 = [13324174682445958882, 8264879976270277307, 17384276151323286344, 10245138781990314555, 6768290815830826969, 16529759952540554615, 11542823007344640576, 12017559147895780053]
OLD = [9368184373582798492, 10977772302975637653, 12587360232368476814, 14196948161761315975, 15806536091154155136, 17416124020546994297, 578967876230281842, 2188555805623121003]
def tern(a, b, c, imm):
    out = 0
    for bit in range(64):
        index = ((a >> bit & 1) << 2) | ((b >> bit & 1) << 1) | (c >> bit & 1)
        if imm >> index & 1: out |= 1 << bit
    return out
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(tern(old[lane], s1[lane], s2[lane], imm))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 213, 74, 37, 204, 150], 17, ('x', 4), 76882, 7), ([98, 227, 213, 202, 37, 204, 150], 17, ('x', 4), 76890, 7), ([98, 35, 253, 199, 37, 252, 232], 31, ('x', 20), 119055, 7), ([98, 227, 245, 65, 37, 192, 255], 16, ('x', 0), 130833, 7), ([98, 163, 245, 66, 37, 201, 0], 17, ('x', 17), 274, 7), ([98, 67, 181, 205, 37, 201, 150], 25, ('x', 9), 76957, 7), ([98, 131, 213, 74, 37, 207, 150], 17, ('x', 31), 76882, 7), ([98, 3, 157, 68, 37, 244, 18], 30, ('x', 28), 9668, 7), ([98, 35, 253, 67, 37, 192, 150], 24, ('x', 16), 77059, 7), ([98, 163, 245, 70, 37, 225, 150], 20, ('x', 17), 77078, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogq", ("x", a), b, 64, cc, size))
                base = [98, 227, 213, 74, 37, 204, 150]
                bad = []
                for idx, val in [(1, 243), (1, 224), (1, 226), (1, 225), (1, 235), (2, 212), (2, 214), (2, 215), (2, 209), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 36), (4, 38), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in (0x96, 0xFF, 0x00, 0xE8, 0x55, 0x12):
                    raw = list([98, 227, 213, 74, 37, 204, 150]); raw[6] = imm
                    zraw = list([98, 227, 213, 202, 37, 204, 150]); zraw[6] = imm
                    for mask in (0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0x1FF, 0xFFFF):
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, imm) & ((1 << 128) - 1), (hex(imm), hex(mask)))
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, zraw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, imm), (hex(imm), hex(mask)))
                # aliasing dest=src1=src2, imm 0x00: old dest is an input, read before write
                m = machine(mod, k={2: 0xB0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 245, 66, 37, 201, 0]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0, 0, 0x00))
                m = machine(mod, k={5: 0xC0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 181, 205, 37, 201, 150]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0, 1, 0x96))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 253, 199, 37, 252, 232]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xF0, 1, 0xE8))
                m = machine(mod, k={1: 0xFF}, zmm={16: pack(OLD), 17: pack(S1), 0: pack(S2)})
                m.step(dec(mod, [98, 227, 245, 65, 37, 192, 255]))
                self.assertEqual(m.zmm[16], model(S1, S2, OLD, 0xFF, 0, 0xFF))
if __name__ == "__main__": unittest.main()
