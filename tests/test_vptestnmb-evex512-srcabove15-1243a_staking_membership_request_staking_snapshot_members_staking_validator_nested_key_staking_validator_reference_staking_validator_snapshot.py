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
    for i in range(64):
        if ((left >> (8 * i)) & 0xFF) & ((right >> (8 * i)) & 0xFF) == 0:
            out |= 1 << i
    return out
def byts(bs):
    out = 0
    for i, w in enumerate(bs): out |= (w & 0xFF) << (8 * i)
    return out
class Evex512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 118, 64, 38, 210], 2, ('x', 18), 17, 6), ([98, 178, 6, 64, 38, 248], 7, ('x', 16), 31, 6), ([98, 146, 126, 64, 38, 199], 0, ('x', 31), 16, 6), ([98, 178, 54, 64, 38, 236], 5, ('x', 20), 25, 6), ([98, 178, 62, 64, 38, 201], 1, ('x', 17), 24, 6), ([98, 146, 94, 64, 38, 245], 6, ('x', 29), 20, 6), ([98, 178, 14, 64, 38, 229], 4, ('x', 21), 30, 6), ([98, 178, 30, 64, 38, 219], 3, ('x', 19), 28, 6), ([98, 178, 102, 64, 38, 214], 2, ('x', 22), 19, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmb", ("k", a), b, 64, cc, size))
                base = [98, 178, 118, 64, 38, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 50), (1, 242), (1, 162), (1, 186), (1, 182), (2, 246), (2, 114), (2, 116), (2, 117), (2, 119), (3, 0), (3, 32), (3, 96), (3, 192), (3, 80), (3, 72), (3, 65), (3, 71), (4, 37), (4, 39), (4, 217), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        pairs = [(0, 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095), (13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095, 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095), (8938538619961731399716016665470564084986243880394928918482374295814509353382364651201249532111268951793354572124324033902502588541297713297622432670722730, 4469269309980865699858008332735282042493121940197464459241187147907254676691182325600624766055634475896677286062162016951251294270648856648811216335361365), (6707587327012793914681724052571101584890977113552637862069772018609490286431132937961156198502538657774467542182787107402035153220591632515184031001870591, 6655416072095541425609736829247026014813044917639782606979114121917834005121602074339006424803951753448527366771028678560677096475996331622027150987820801), (3312311058617422219262701077603671083303783660776566047208785713678530063500214665672361533652489606496157966473013639691114223352419987691188160517243136, 10095496871325174880311323920602175044175582159815827330514775730043233966573332311129512764514413821193873891713472411162639659459526582255245488488840959), (6717023150812729662771613061127351009265837050221476424964943460837053132410848567287945751700643568826282227310989963398937303468885068017622060869353985, 78612621409200495165412648669270301315410948714116678916751972283432879540954670094100859569795105455141851896474515680674574946409498585797092616700930), (788694584114270417622001470482696831028197989446611375160209496689515531180796880988345546950994319275884226952146238285514934283055680585084332294475535, 12619113345828326681952023527723149296451167831145782002563351947032248498892750095813528751215909108414147631234339812568238948528890889361349316711608560), (1, 1), (13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095, 0)]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for left, right in pairs:
                    m = machine(mod, k={2: (1 << 64) - 1}, zmm={17: left, 18: right})
                    m.step(dec(mod, [98, 178, 118, 64, 38, 210]))
                    self.assertEqual(m.k[2], model(left, right), (hex(left), hex(right)))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={31: pairs[1][0], 16: pairs[1][1]})
                m.step(dec(mod, [98, 178, 6, 64, 38, 248]))
                self.assertEqual(m.k[7], model(pairs[1][0], pairs[1][1]))
                m = machine(mod, k={0: (1 << 64) - 1}, zmm={16: pairs[2][0], 31: pairs[2][1]})
                m.step(dec(mod, [98, 146, 126, 64, 38, 199]))
                self.assertEqual(m.k[0], model(pairs[2][0], pairs[2][1]))
                m = machine(mod, k={5: (1 << 64) - 1}, zmm={25: pairs[3][0], 20: pairs[3][1]})
                m.step(dec(mod, [98, 178, 54, 64, 38, 236]))
                self.assertEqual(m.k[5], model(pairs[3][0], pairs[3][1]))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 512) - 1
            # zero first source: every byte AND is zero, all k bits set
            m = machine(mod, zmm={17: 0, 18: full})
            m.step(dec(mod, [98, 178, 118, 64, 38, 210]))
            self.assertEqual(m.k[2], (1 << 64) - 1)
            # both all-ones: every byte AND nonzero, no k bits
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={17: full, 18: full})
            m.step(dec(mod, [98, 178, 118, 64, 38, 210]))
            self.assertEqual(m.k[2], 0)
            # disjoint bytes (0xAA vs 0x55): all k bits set
            m = machine(mod, zmm={17: byts([0xAA] * 64), 18: byts([0x55] * 64)})
            m.step(dec(mod, [98, 178, 118, 64, 38, 210]))
            self.assertEqual(m.k[2], (1 << 64) - 1)
            # lone overlapping bit in byte 63 clears only k bit 63
            m = machine(mod, zmm={17: byts([0] * 63 + [0x80]), 18: byts([0] * 63 + [0x80])})
            m.step(dec(mod, [98, 178, 118, 64, 38, 210]))
            self.assertEqual(m.k[2], ((1 << 64) - 1) ^ (1 << 63))
            # lone overlapping bit in byte 0 clears only k bit 0
            m = machine(mod, zmm={17: 1, 18: 1})
            m.step(dec(mod, [98, 178, 118, 64, 38, 210]))
            self.assertEqual(m.k[2], ((1 << 64) - 1) ^ 1)
if __name__ == "__main__": unittest.main()
