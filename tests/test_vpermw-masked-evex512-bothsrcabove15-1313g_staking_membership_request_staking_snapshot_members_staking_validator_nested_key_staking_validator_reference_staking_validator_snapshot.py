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
def words(ws):
    out = 0
    for i, w in enumerate(ws): out |= (w & 0xFFFF) << (16 * i)
    return out
def model(index, table, old, mask, z):
    out = 0
    for i in range(32):
        if (mask >> i) & 1:
            w = (table >> (16 * (((index >> (16 * i)) & 0xFFFF) & 31))) & 0xFFFF
        elif z:
            w = 0
        else:
            w = (old >> (16 * i)) & 0xFFFF
        out |= w << (16 * i)
    return out
TABLE = words([0x1000 + i for i in range(32)])
OLD = words([0xE000 + i for i in range(32)])
class Evex512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 67, 141, 210], 2, ('x', 18), 113, 6), ([98, 178, 245, 195, 141, 210], 2, ('x', 18), 369, 6), ([98, 50, 133, 71, 141, 248], 15, ('x', 16), 255, 6), ([98, 146, 253, 193, 141, 199], 0, ('x', 31), 304, 6), ([98, 50, 181, 69, 141, 204], 9, ('x', 20), 185, 6), ([98, 50, 189, 65, 141, 193], 8, ('x', 17), 56, 6), ([98, 146, 221, 198, 141, 253], 7, ('x', 29), 468, 6), ([98, 50, 141, 68, 141, 229], 12, ('x', 21), 158, 6), ([98, 178, 157, 194, 141, 219], 3, ('x', 19), 348, 6), ([98, 50, 229, 67, 141, 214], 10, ('x', 22), 115, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermw", ("x", a), b, 64, cc, size))
                base = [98, 178, 245, 67, 141, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 162), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 3), (3, 35), (3, 99), (3, 83), (3, 75), (3, 64), (4, 140), (4, 142), (4, 114), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        cases = [([98, 178, 245, 67, 141, 210], 2, 17, 18, 3, 0, 6342287956636693681128899391723610065957530180621119471881408901006937989881776425902959546301933860875038531319534559699694422750340302058445885997056, 4294967295), ([98, 178, 245, 195, 141, 210], 2, 17, 18, 3, 1, 3121843820701823641616049049275644061952412590678563855534109788720002712111227705033589330444586027885156868394087844607800820812892945631805471, 0), ([98, 50, 133, 71, 141, 248], 15, 31, 16, 7, 0, 5728499121204687433127131787549605997991746210320432015509874970070969372560476251481292881566395486614291015541867042775735570463021118315166243094531, 2863311530), ([98, 146, 253, 193, 141, 199], 0, 16, 31, 1, 1, 13401465641985960405892896098814122517413408290411772258251680034820757092083665200375971338620601493829156819655166516294054188389196229644375203120087039, 1431655765), ([98, 50, 181, 69, 141, 204], 9, 25, 20, 5, 0, 190063951887247947231417094969744747836843404780977055554832182663120497044750486245600016273048561091664960458258003698490425671969759511714358213345248, 2147483648), ([98, 50, 189, 65, 141, 193], 8, 24, 17, 1, 0, 0, 1), ([98, 146, 221, 198, 141, 253], 7, 20, 29, 6, 1, 6342291078480514382952541007772659341601592133033710150445264435116726709884488537130664579891264305461066416476402953787539030551161114951391517802527, 4294901760), ([98, 50, 141, 68, 141, 229], 12, 30, 21, 4, 0, 2045903469550221507460074605337789316924358733899755832148506362743346302293167381856485411265777983598331807893684965909620284198804130768196532961301, 65535), ([98, 178, 157, 194, 141, 219], 3, 28, 19, 2, 1, 204593156633514714176949390493328609244113311542710360836283419113554097740921418877081310360016389923481640527074940984216834592793752084926003347488, 305419896), ([98, 50, 229, 67, 141, 214], 10, 19, 22, 3, 0, 6710348547945330090474318052381868813472440466156382868174798344704390835715524369480664796768138990678559694502247663260024821942119611744871260574810112, 4294967295)]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, dest, src1, src2, kreg, z, index, mask in cases:
                    m = machine(mod, k={kreg: mask}, zmm={dest: OLD, src1: index, src2: TABLE})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[dest], model(index, TABLE, OLD, mask, z), (raw, hex(index), hex(mask)))
                    self.assertEqual(m.xmm[dest], m.zmm[dest] & ((1 << 128) - 1))
    def test_anchors(self):
        for mod in MODULES:
            ident = words(list(range(32)))
            # identity index, full mask, merging: dest = table
            m = machine(mod, k={3: (1 << 32) - 1}, zmm={2: OLD, 17: ident, 18: TABLE})
            m.step(dec(mod, [98, 178, 245, 67, 141, 210]))
            self.assertEqual(m.zmm[2], TABLE)
            # reverse index
            rev = words([31 - i for i in range(32)])
            m = machine(mod, k={3: (1 << 32) - 1}, zmm={2: OLD, 17: rev, 18: TABLE})
            m.step(dec(mod, [98, 178, 245, 67, 141, 210]))
            self.assertEqual(m.zmm[2], words([0x1000 + 31 - i for i in range(32)]))
            # index masked to 5 bits: 0xFFFF -> 31, 0xFFE0 -> 0, 33 -> 1
            idx = words([0xFFFF, 0xFFE0, 33] + [0] * 29)
            m = machine(mod, k={3: (1 << 32) - 1}, zmm={2: OLD, 17: idx, 18: TABLE})
            m.step(dec(mod, [98, 178, 245, 67, 141, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFF, 0x101F)
            self.assertEqual((m.zmm[2] >> 16) & 0xFFFF, 0x1000)
            self.assertEqual((m.zmm[2] >> 32) & 0xFFFF, 0x1001)
            # merging mask 0: old dest kept; zeroing mask 0: dest zero
            m = machine(mod, k={3: 0}, zmm={2: OLD, 17: ident, 18: TABLE})
            m.step(dec(mod, [98, 178, 245, 67, 141, 210]))
            self.assertEqual(m.zmm[2], OLD)
            m = machine(mod, k={3: 0}, zmm={2: OLD, 17: ident, 18: TABLE})
            m.step(dec(mod, [98, 178, 245, 195, 141, 210]))
            self.assertEqual(m.zmm[2], 0)
            # mask only word 31 merging / zeroing
            m = machine(mod, k={3: 1 << 31}, zmm={2: OLD, 17: ident, 18: TABLE})
            m.step(dec(mod, [98, 178, 245, 67, 141, 210]))
            self.assertEqual(m.zmm[2], (OLD & ((1 << 496) - 1)) | (0x101F << 496))
            m = machine(mod, k={3: 1 << 31}, zmm={2: OLD, 17: ident, 18: TABLE})
            m.step(dec(mod, [98, 178, 245, 195, 141, 210]))
            self.assertEqual(m.zmm[2], 0x101F << 496)
if __name__ == "__main__": unittest.main()
