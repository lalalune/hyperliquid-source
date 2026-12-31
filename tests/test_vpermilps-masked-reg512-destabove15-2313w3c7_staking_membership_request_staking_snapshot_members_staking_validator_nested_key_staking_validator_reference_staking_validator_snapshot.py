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
    for i, v in enumerate(vals): out |= (v & ((1 << 32) - 1)) << (32 * i)
    return out
S1 = [2135587861, 2285946393, 2436304925, 2586663457, 2737021989, 2887380521, 3037739053, 3188097585, 3338456117, 3488814649, 3639173181, 3789531713, 3939890245, 4090248777, 4240607309, 95998545]
S2 = [2020724450, 2564041403, 3303758664, 4011614779, 371367897, 833115511, 1643889216, 2375217877, 3083337092, 3708548932, 180419596, 706959829, 1455032930, 2091865361, 2782089423, 3287778433]
OLD = [2445581980, 805050517, 3459486350, 1818954887, 178423424, 2832859257, 1192327794, 3846763627, 2206232164, 565700701, 3220136534, 1579605071, 4234040904, 2593509441, 952977978, 3607413811]
def model(s1, s2, old, mask, z, imm):
    # s2 is the sole source; s1 kept only for call-shape parity
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            src_lane = (lane & ~3) | ((imm >> (2 * (lane & 3))) & 3)
            out.append(s2[src_lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 125, 74, 4, 204, 150], 17, ('x', 4), 2402, 7), ([98, 227, 125, 202, 4, 204, 150], 17, ('x', 4), 2410, 7), ([98, 35, 125, 207, 4, 252, 27], 31, ('x', 20), 447, 7), ([98, 227, 125, 73, 4, 192, 255], 16, ('x', 0), 4081, 7), ([98, 163, 125, 74, 4, 201, 0], 17, ('x', 17), 2, 7), ([98, 67, 125, 205, 4, 201, 150], 25, ('x', 9), 2413, 7), ([98, 131, 125, 74, 4, 207, 150], 17, ('x', 31), 2402, 7), ([98, 3, 125, 76, 4, 244, 27], 30, ('x', 28), 436, 7), ([98, 35, 125, 75, 4, 192, 150], 24, ('x', 16), 2403, 7), ([98, 163, 125, 78, 4, 225, 150], 20, ('x', 17), 2406, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermilps", ("x", a), b, 32, cc, size))
                base = [98, 227, 125, 74, 4, 204, 150]
                bad = []
                for idx, val in [(1, 243), (1, 224), (1, 226), (1, 225), (1, 235), (2, 117), (2, 124), (2, 126), (2, 127), (2, 253), (2, 121), (2, 61), (3, 10), (3, 42), (3, 106), (3, 90), (3, 72), (3, 66), (4, 3), (4, 0), (4, 255), (4, 5), (5, 76), (5, 12), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in (0x00, 0xFF, 0x96, 0x1B, 0xE4, 0x55, 0xAA, 0x1E, 0xB1, 0x4E):
                    raw = list([98, 227, 125, 74, 4, 204, 150]); raw[6] = imm
                    zraw = list([98, 227, 125, 202, 4, 204, 150]); zraw[6] = imm
                    for mask in (0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0x1FFFF, 0xF0F0):
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, imm) & ((1 << 128) - 1), (hex(imm), hex(mask)))
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, zraw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, imm), (hex(imm), hex(mask)))
                # aliasing dest=src, imm 0x00: source read before write
                m = machine(mod, k={2: 0xB0B0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 125, 74, 4, 201, 0]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0B0, 0, 0x00))
                m = machine(mod, k={5: 0xC0C0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 125, 205, 4, 201, 150]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0C0, 1, 0x96))
                m = machine(mod, k={7: 0xF0F0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 125, 207, 4, 252, 27]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xF0F0, 1, 0x1B))
                m = machine(mod, k={1: 0xFFFF}, zmm={16: pack(OLD), 17: pack(S1), 0: pack(S2)})
                m.step(dec(mod, [98, 227, 125, 73, 4, 192, 255]))
                self.assertEqual(m.zmm[16], model(S1, S2, OLD, 0xFFFF, 0, 0xFF))
if __name__ == "__main__": unittest.main()
