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
def model(left, right):
    out = 0
    for i in range(32):
        if ((left >> (16 * i)) & 0xFFFF) & ((right >> (16 * i)) & 0xFFFF) == 0:
            out |= 1 << i
    return out
def words(ws):
    out = 0
    for i, w in enumerate(ws): out |= (w & 0xFFFF) << (16 * i)
    return out
class Evex512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 246, 64, 38, 210], 2, ('x', 18), 17, 6), ([98, 178, 134, 64, 38, 248], 7, ('x', 16), 31, 6), ([98, 146, 254, 64, 38, 199], 0, ('x', 31), 16, 6), ([98, 178, 182, 64, 38, 236], 5, ('x', 20), 25, 6), ([98, 178, 190, 64, 38, 201], 1, ('x', 17), 24, 6), ([98, 146, 222, 64, 38, 245], 6, ('x', 29), 20, 6), ([98, 178, 142, 64, 38, 229], 4, ('x', 21), 30, 6), ([98, 178, 158, 64, 38, 219], 3, ('x', 19), 28, 6), ([98, 178, 230, 64, 38, 214], 2, ('x', 22), 19, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmw", ("k", a), b, 32, cc, size))
                base = [98, 178, 246, 64, 38, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 50), (1, 242), (1, 162), (1, 186), (1, 182), (2, 118), (2, 242), (2, 244), (2, 245), (2, 247), (3, 0), (3, 32), (3, 96), (3, 192), (3, 80), (3, 72), (3, 65), (3, 71), (4, 37), (4, 39), (4, 217), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        pairs = [(0, 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095), (13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095, 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095), (8938538619961731399716016665470564084986243880394928918482374295814509353382364651201249532111268951793354572124324033902502588541297713297622432670722730, 4469269309980865699858008332735282042493121940197464459241187147907254676691182325600624766055634475896677286062162016951251294270648856648811216335361365), (6703918512319590656050027600704720605350225275322795269816220577258537041230144926602204141248229997034146181338396951426774351348557774758722019130408959, 6703713928528250430747539492025570490654790725222033906665326565846983254047161477373678005370650346367500693614301267987712956118914380674085123159687169), (6342287956636693681128899391723610065957530180621119471881408901006937989881776425902959546301933860875038531319534559699694422750340302058445885997056, 13401465641985960405892896098814122517413408290411772258251680034820757092083665200375971338620601493829156819655166516294054188389196229644375203120087039), (6703955112089768472947359082347875058636065326566083209882363930814211591236105340664645890559568987507507169550478091089536794701559126433592741401329665, 306881149933355187568990845955714739778372667650733590509123617165160760823206364707435915965674933093224167293349672576038981285301295415954992529410), (52170458871371973150093482483291230068013096578180518979469110675960171323243373450590950576524916061050707619402669458574917831953099493954994743214335, 13355637471071225126423931515722554897411352724014212858744092333045803858750303603351283347590378511628981150567083381395178964979993470452478654262869760), (1, 1), (13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095, 0)]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for left, right in pairs:
                    m = machine(mod, k={2: (1 << 64) - 1}, zmm={17: left, 18: right})
                    m.step(dec(mod, [98, 178, 246, 64, 38, 210]))
                    self.assertEqual(m.k[2], model(left, right), (hex(left), hex(right)))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={31: pairs[1][0], 16: pairs[1][1]})
                m.step(dec(mod, [98, 178, 134, 64, 38, 248]))
                self.assertEqual(m.k[7], model(pairs[1][0], pairs[1][1]))
                m = machine(mod, k={0: (1 << 64) - 1}, zmm={16: pairs[2][0], 31: pairs[2][1]})
                m.step(dec(mod, [98, 146, 254, 64, 38, 199]))
                self.assertEqual(m.k[0], model(pairs[2][0], pairs[2][1]))
                m = machine(mod, k={5: (1 << 64) - 1}, zmm={25: pairs[3][0], 20: pairs[3][1]})
                m.step(dec(mod, [98, 178, 182, 64, 38, 236]))
                self.assertEqual(m.k[5], model(pairs[3][0], pairs[3][1]))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 512) - 1
            # zero first source: every word AND is zero, all k bits set
            m = machine(mod, zmm={17: 0, 18: full})
            m.step(dec(mod, [98, 178, 246, 64, 38, 210]))
            self.assertEqual(m.k[2], (1 << 32) - 1)
            # both all-ones: every word AND nonzero, no k bits
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={17: full, 18: full})
            m.step(dec(mod, [98, 178, 246, 64, 38, 210]))
            self.assertEqual(m.k[2], 0)
            # disjoint words (0xAAAA vs 0x5555): all k bits set
            m = machine(mod, zmm={17: words([0xAAAA] * 32), 18: words([0x5555] * 32)})
            m.step(dec(mod, [98, 178, 246, 64, 38, 210]))
            self.assertEqual(m.k[2], (1 << 32) - 1)
            # lone overlapping bit in word 31 clears only k bit 31
            m = machine(mod, zmm={17: words([0] * 31 + [0x8000]), 18: words([0] * 31 + [0x8000])})
            m.step(dec(mod, [98, 178, 246, 64, 38, 210]))
            self.assertEqual(m.k[2], ((1 << 32) - 1) ^ (1 << 31))
            # lone overlapping bit in word 0 clears only k bit 0
            m = machine(mod, zmm={17: 1, 18: 1})
            m.step(dec(mod, [98, 178, 246, 64, 38, 210]))
            self.assertEqual(m.k[2], ((1 << 32) - 1) ^ 1)
if __name__ == "__main__": unittest.main()
