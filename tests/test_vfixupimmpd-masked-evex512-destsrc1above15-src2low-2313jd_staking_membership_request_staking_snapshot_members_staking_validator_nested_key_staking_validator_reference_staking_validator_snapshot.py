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
def pack64(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def lane(x, table, old):
    sign, exp, frac = x >> 63, (x >> 52) & 0x7FF, x & ((1 << 52) - 1)
    if exp == 0x7FF and frac: token = 0 if frac >> 51 & 1 else 1
    elif exp == 0 and frac == 0: token = 2
    elif x == 0x3FF0000000000000: token = 3
    elif exp == 0x7FF: token = 4 if sign else 5
    elif sign: token = 6
    else: token = 7
    resp = (table >> (4 * token)) & 0xF
    vals = [old, x, x | 0x0008000000000000, 0xFFF8000000000000, 0xFFF0000000000000,
            0x7FF0000000000000, sign << 63 | 0x7FF0000000000000, 0x8000000000000000,
            0, 0xBFF0000000000000, 0x3FF0000000000000, 0x3FE0000000000000,
            0x4056800000000000, 0x3FF921FB54442D18, 0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF]
    return vals[resp]
SRC1 = [0x7FF8000000000001, 0x7FF0000000000001, 0x8000000000000000, dbits(1.0),
        0xFFF0000000000000, 0x7FF0000000000000, dbits(-2.5), dbits(3.5)]
TABLE = [0x76543210, 0xFEDCBA98, 0x01234567, 0x89ABCDEF, 0x11111111, 0x22222222, 0x33333333, 0x44444444]
OLD = [0x3FF0000000000000 + i for i in range(8)]
def model(mask, z):
    return pack64([lane(SRC1[i], TABLE[i], OLD[i]) if mask >> i & 1 else (0 if z else OLD[i]) for i in range(8)])
ALL = (1 << 8) - 1
BASE = [98, 227, 245, 67, 84, 228, 27]
BASEZ = [98, 227, 245, 195, 84, 228, 0]
class MaskedReg512DestSrc1Above15Src2Low(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc in [([98, 227, 245, 67, 84, 228, 27],20,('x',4),6931), ([98, 227, 245, 195, 84, 228, 0],20,('x',4),27), ([98, 227, 253, 65, 84, 192, 3],16,('x',0),769), ([98, 67, 133, 199, 84, 255, 255],31,('x',15),65535), ([98, 67, 205, 69, 84, 201, 2],25,('x',9),613), ([98, 195, 141, 194, 84, 214, 7],18,('x',14),2026), ([98, 227, 229, 70, 84, 207, 64],17,('x',7),16438), ([98, 67, 157, 65, 84, 240, 12],30,('x',8),3265)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vfixupimmpd", ("x", a), b, 8, cc, 7))
                bad = []
                for idx, val in [(1,0xF3),(1,0xA3),(1,0xE2),(1,0xE1),(1,0xE0),(2,0xF4),(2,0xF6),(2,0xF7),(2,0xF1),(3,0x40),(3,0x00),(3,0x20),(3,0x60),(3,0x50),(3,0x4B),(4,0x53),(4,0x55),(5,0x64),(5,0x24),(5,0xA4)]:
                    bb = list(BASE); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + BASE); bad.append([0x48] + BASE)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, ALL, 0xAA, 0x55, 0x81, 0x0F, 1, 1 << 7]:
                    for raw, z in [(BASE, 0), (BASEZ, 1)]:
                        m = machine(mod, k={3: mask}, zmm={20: pack64(OLD), 17: pack64(SRC1), 4: pack64(TABLE)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[20], model(mask, z), (hex(mask), z))
                        self.assertEqual(m.xmm[20], model(mask, z) & ((1 << 128) - 1))
                # all response nibbles via token 7 (positive finite) table sweep
                for resp in range(16):
                    tbl = [resp << 28] * 8
                    src = [dbits(2.0)] * 8
                    m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 17: pack64(src), 4: pack64(tbl)})
                    m.step(dec(mod, BASE))
                    want = pack64([lane(src[i], tbl[i], OLD[i]) for i in range(8)])
                    self.assertEqual(m.zmm[20], want, resp)
                # anchors: lane0 QNaN resp0 -> old; lane3 +1 resp12 -> 90.0
                m = machine(mod, k={3: ALL}, zmm={20: pack64(OLD), 17: pack64(SRC1), 4: pack64(TABLE)})
                m.step(dec(mod, BASE))
                lanes = [(m.zmm[20] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
                self.assertEqual(lanes[0], OLD[0])
                self.assertEqual(lanes[3], dbits(90.0))
                m = machine(mod, k={7: ALL}, zmm={31: pack64(OLD), 31: pack64(SRC1), 15: pack64(TABLE)})
                # dest aliases src1 (31): old dest is SRC1 there; model with OLD=SRC1
                m.step(dec(mod, [98, 67, 133, 199, 84, 255, 255]))
                want = pack64([lane(SRC1[i], TABLE[i], SRC1[i]) for i in range(8)])
                self.assertEqual(m.zmm[31], want)
                m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 17: pack64(SRC1), 4: pack64(TABLE)})
                m.step(dec(mod, BASE)); self.assertEqual(m.zmm[20], pack64(OLD))
                m = machine(mod, k={3: 0}, zmm={20: pack64(OLD), 17: pack64(SRC1), 4: pack64(TABLE)})
                m.step(dec(mod, BASEZ)); self.assertEqual(m.zmm[20], 0)
if __name__ == "__main__": unittest.main()
