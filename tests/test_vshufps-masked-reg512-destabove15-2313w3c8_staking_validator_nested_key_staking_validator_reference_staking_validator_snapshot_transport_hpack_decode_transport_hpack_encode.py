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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
S1 = [2135587861, 2285946393, 2436304925, 2586663457, 2737021989, 2887380521, 3037739053, 3188097585, 3338456117, 3488814649, 3639173181, 3789531713, 3939890245, 4090248777, 4240607309, 95998545]
S2 = [2020724450, 2564041403, 3303758664, 4011614779, 371367897, 833115511, 1643889216, 2375217877, 3083337092, 3708548932, 180419596, 706959829, 1455032930, 2091865361, 2782089423, 3287778433]
OLD = [2445581980, 805050517, 3459486350, 1818954887, 178423424, 2832859257, 1192327794, 3846763627, 2206232164, 565700701, 3220136534, 1579605071, 4234040904, 2593509441, 952977978, 3607413811]
def model(s1, s2, old, mask, z, imm):
    shuf = [0] * 16
    for chunk in range(4):
        b = 4 * chunk
        shuf[b] = s1[b + (imm & 3)]
        shuf[b + 1] = s1[b + (imm >> 2 & 3)]
        shuf[b + 2] = s2[b + (imm >> 4 & 3)]
        shuf[b + 3] = s2[b + (imm >> 6 & 3)]
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(shuf[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 225, 84, 74, 198, 204, 150], 17, ('x', 4), 76882, 7), ([98, 225, 84, 202, 198, 204, 150], 17, ('x', 4), 76890, 7), ([98, 33, 124, 199, 198, 252, 232], 31, ('x', 20), 119055, 7), ([98, 225, 116, 65, 198, 192, 255], 16, ('x', 0), 130833, 7), ([98, 161, 116, 66, 198, 201, 0], 17, ('x', 17), 274, 7), ([98, 65, 52, 205, 198, 201, 150], 25, ('x', 9), 76957, 7), ([98, 129, 84, 74, 198, 207, 150], 17, ('x', 31), 76882, 7), ([98, 1, 28, 68, 198, 244, 18], 30, ('x', 28), 9668, 7), ([98, 33, 124, 67, 198, 192, 150], 24, ('x', 16), 77059, 7), ([98, 161, 116, 70, 198, 225, 150], 20, ('x', 17), 77078, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vshufps", ("x", a), b, 32, cc, size))
                base = [98, 225, 84, 74, 198, 204, 150]
                bad = []
                for idx, val in [(1, 241), (1, 224), (1, 226), (1, 227), (1, 233), (2, 80), (2, 85), (2, 86), (2, 212), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (4, 199), (4, 3), (4, 0), (4, 255), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in (0x00, 0x01, 0x0F, 0x10, 0x1F, 0x96, 0xFF, 0xE0, 0x61, 0xE8, 0x12):
                    raw = list([98, 225, 84, 74, 198, 204, 150]); raw[6] = imm
                    zraw = list([98, 225, 84, 202, 198, 204, 150]); zraw[6] = imm
                    for mask in (0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0x1FFFF, 0xF0F0):
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, imm) & ((1 << 128) - 1), (hex(imm), hex(mask)))
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, zraw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, imm), (hex(imm), hex(mask)))
                # aliasing dest=src1=src2, imm 0x00: sources read before write
                m = machine(mod, k={2: 0xB0B0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 116, 66, 198, 201, 0]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0, 0, 0x00))
                m = machine(mod, k={5: 0xC0C0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 52, 205, 198, 201, 150]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0C0, 1, 0x96))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 124, 199, 198, 252, 232]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xF0F0, 1, 0xE8))
                m = machine(mod, k={1: 0xFFFF}, zmm={16: pack(OLD), 17: pack(S1), 0: pack(S2)})
                m.step(dec(mod, [98, 225, 116, 65, 198, 192, 255]))
                self.assertEqual(m.zmm[16], model(S1, S2, OLD, 0xFFFF, 0, 0xFF))
if __name__ == "__main__": unittest.main()
