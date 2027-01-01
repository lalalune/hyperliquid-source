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
def model(a, b):
    out = 0
    for i in range(8):
        if ((a >> (64 * i)) & 0xFFFFFFFFFFFFFFFF) & ((b >> (64 * i)) & 0xFFFFFFFFFFFFFFFF):
            out |= 1 << i
    return out
def lanes(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
class RegSrcAbove15KDest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 229, 72, 39, 209], 2, ('x', 17), 48, 6), ([98, 146, 133, 72, 39, 255], 7, ('x', 31), 240, 6), ([98, 178, 253, 72, 39, 192], 0, ('x', 16), 0, 6), ([98, 146, 181, 72, 39, 233], 5, ('x', 25), 144, 6), ([98, 146, 189, 72, 39, 200], 1, ('x', 24), 128, 6), ([98, 178, 221, 72, 39, 244], 6, ('x', 20), 64, 6), ([98, 146, 141, 72, 39, 230], 4, ('x', 30), 224, 6), ([98, 146, 157, 72, 39, 220], 3, ('x', 28), 192, 6), ([98, 178, 245, 72, 39, 211], 2, ('x', 19), 16, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestmq", ("k", a), b, 8, cc, size))
                base = [98, 178, 229, 72, 39, 209]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 50), (1, 162), (1, 242), (1, 186), (1, 182), (2, 101), (2, 225), (2, 228), (2, 230), (2, 231), (3, 8), (3, 40), (3, 104), (3, 200), (3, 88), (3, 64), (3, 73), (3, 79), (4, 38), (4, 40), (4, 56), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for a, b in [(0, 0), (13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095, 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095), (13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095, 0), (0, 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095), (12619113345828326681952023527723149296451167831145782002563351947032248498892750095813528751215909108414147631234339812568238948528890889361349316711608560, 788694584114270417622001470482696831028197989446611375160209496689515531180796880988345546950994319275884226952146238285514934283055680585084332294475535), (315216049571155833698232320801148910441101082520672838125280631174000525803391445394710534172164082211699539977437185, 5814709794364855124394590463104036274837674833642228122581964848626741778147288488638989768421309770856051614009409834451144387604774913), (6703903964971298550150431861250726509034045817338396195645808915772573307121313864524192950629141098514784679015155657345104329783898672915800861676929024, 6703903964971298549423593136955119618445320003253997182077752527949190722952233112277681347537762329175247179171330393508649553028047897030632787329155071), (11662629565617752377078044800141425213763076475311673971916202129095684035246152945152032714274574470727177457316642425623280734302130176708087552203995838, 59590257466411541889478805187823077271934090845940578317289014960488639242196295278395953583271105716449030647415212133798255384034490477804870246845935), (726838724295606890549323807888004534353641360687318060281490199180639288113397923326191050713763565560762521606266177933534601628614656, 726838724295606890549323807888004534353641360687318060281490199180639288113397923326191050713763565560762521606266177933534601628614656), (1, 9223372036854775808)]:
                    m = machine(mod, k={2: (1 << 64) - 1}, zmm={3: a, 17: b})
                    m.step(dec(mod, [98, 178, 229, 72, 39, 209]))
                    self.assertEqual(m.k[2], model(a, b), (hex(a), hex(b)))
                m = machine(mod, k={7: (1 << 64) - 1}, zmm={15: 0xffffffffffffffff7777777777777777000000000000000055555555555555550000000000000000333333333333333300000000000000001111111111111111, 31: 0x10000000000000000000000000000000055555555555555554444444444444444000000000000000022222222222222221111111111111111})
                m.step(dec(mod, [98, 146, 133, 72, 39, 255]))
                self.assertEqual(m.k[7], model(0xffffffffffffffff7777777777777777000000000000000055555555555555550000000000000000333333333333333300000000000000001111111111111111, 0x10000000000000000000000000000000055555555555555554444444444444444000000000000000022222222222222221111111111111111))
                m = machine(mod, k={0: (1 << 64) - 1}, zmm={0: 0x10000000000000000000000000000000100000000000000000000000000000001000000000000000000000000000000010000000000000000, 16: 0x1000000000000000100000000000000010000000000000001})
                m.step(dec(mod, [98, 178, 253, 72, 39, 192]))
                self.assertEqual(m.k[0], model(0x10000000000000000000000000000000100000000000000000000000000000001000000000000000000000000000000010000000000000000, 0x1000000000000000100000000000000010000000000000001))
                m = machine(mod, k={5: (1 << 64) - 1}, zmm={9: 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff, 25: 0x80000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000})
                m.step(dec(mod, [98, 146, 181, 72, 39, 233]))
                self.assertEqual(m.k[5], model(0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff, 0x80000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 512) - 1
            # all qwords nonzero in both: every dest k bit set
            m = machine(mod, zmm={3: full, 17: full})
            m.step(dec(mod, [98, 178, 229, 72, 39, 209]))
            self.assertEqual(m.k[2], 0xFF)
            # second source zero: no dest k bit set, upper k bits zeroed
            m = machine(mod, k={2: (1 << 64) - 1}, zmm={3: full, 17: 0})
            m.step(dec(mod, [98, 178, 229, 72, 39, 209]))
            self.assertEqual(m.k[2], 0)
            # disjoint qword bits AND to zero in every lane
            m = machine(mod, zmm={3: lanes([0xF0F0F0F0F0F0F0F0] * 8), 17: lanes([0x0F0F0F0F0F0F0F0F] * 8)})
            m.step(dec(mod, [98, 178, 229, 72, 39, 209]))
            self.assertEqual(m.k[2], 0)
            # lone shared bit in top qword sets only dest k bit 7
            m = machine(mod, zmm={3: 1 << (64 * 7), 17: (1 << (64 * 7)) | 0xFFFF})
            m.step(dec(mod, [98, 178, 229, 72, 39, 209]))
            self.assertEqual(m.k[2], 0x80)
            # alternating lanes: shared only in even qwords
            m = machine(mod, zmm={3: full, 17: lanes([1, 0, 1, 0, 1, 0, 1, 0])})
            m.step(dec(mod, [98, 178, 229, 72, 39, 209]))
            self.assertEqual(m.k[2], 0b01010101)
if __name__ == "__main__": unittest.main()
