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
def machine(mod, xmm=None, k=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def model(s1, s2):
    out = 0
    for i in range(16):
        if ((s1 >> (32 * i)) & 0xFFFFFFFF) & ((s2 >> (32 * i)) & 0xFFFFFFFF) == 0:
            out |= 1 << i
    return out
class Evex512RegSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 118, 64, 39, 210], 2, ('x', 18), 17, 6), ([98, 178, 6, 64, 39, 248], 7, ('x', 16), 31, 6), ([98, 242, 126, 64, 39, 192], 0, ('x', 0), 16, 6), ([98, 242, 54, 64, 39, 235], 5, ('x', 3), 25, 6), ([98, 146, 62, 64, 39, 207], 1, ('x', 31), 24, 6), ([98, 210, 94, 64, 39, 217], 3, ('x', 9), 20, 6), ([98, 210, 14, 64, 39, 231], 4, ('x', 15), 30, 6), ([98, 178, 30, 64, 39, 241], 6, ('x', 17), 28, 6), ([98, 242, 102, 64, 39, 210], 2, ('x', 2), 19, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmd", ("k", a), b, 64, cc, size))
                base = [98, 178, 118, 64, 39, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 50), (1, 162), (1, 186), (1, 182), (2, 246), (2, 114), (2, 116), (2, 117), (2, 119), (3, 192), (3, 80), (3, 72), (3, 0), (3, 32), (3, 96), (3, 65), (3, 71), (4, 38), (4, 40), (4, 37), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for s1, s2 in [(0, 0), (13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095, 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095), (10595428066591236872548144064149882162471168520419200850623407737577147305347315447525922488909059480663689476949339140878988354234882290330288153485441925, 13189777465590030054662796102846938111466365142368313327719658263298863074452810751409138266080935313869525228012985985864993127541553345040699829758829363), (7565017732643812499979049771802585393813932282987473195654643849912238976205423743520382042356169245901688795320656363204434258278006534023337405123107389, 7565017732643812499979049771802585393813932282987473195654643849912238976205423743520382042356169245901688795320656363204434258278006534023337405123107389), (8938538619961731399716016665470564084986243880394928918482374295814509353382364651201249532111268951793354572124324033902502588541297713297622432670722730, 4469269309980865699858008332735282042493121940197464459241187147907254676691182325600624766055634475896677286062162016951251294270648856648811216335361365), (3121748550315992231381597229793166305748598142664971150859156959625371738819765620120306103063491971159826931121406622895447975679288285306290176, 3121748550315992231381597229793166305748598142664971150859156959625371738819765620120306103063491971159826931121406622895447975679288285306290176), (2376318934646226136476584418873310714422568494505337573882316598415922477600938465904363063825838582429485434882911558870158571093080841371575098510559969, 0), (0, 4970668333645019317864397733274759772829039302370051037414782710386097482702374645131880974526394474412248292637460608373556133915425670094319175200076431)]:
                    m = machine(mod, xmm={17: s1, 18: s2}, k={2: (1 << 64) - 1})
                    m.step(dec(mod, [98, 178, 118, 64, 39, 210]))
                    self.assertEqual(m.k[2], model(s1, s2), (hex(s1), hex(s2)))
                m = machine(mod, xmm={31: 0xc1f9f3beb928c5c1b05797c4a78669c79eb53bca95e40dcd8d12dfd08441b1d37b7083d6729f55d969ce27dc60fcf9df582bcbe24f5a9de546896fe83db841eb, 16: 0x250bc896a35cb3d521ad9f149ffe8a531e4f75929ca060d11af14c109942374f1793228e95e40dcd1434f90c9285e44b10d6cf8a8f27bac90d78a6088bc99147}, k={7: (1 << 64) - 1})
                m.step(dec(mod, [98, 178, 6, 64, 39, 248]))
                self.assertEqual(m.k[7], model(0xc1f9f3beb928c5c1b05797c4a78669c79eb53bca95e40dcd8d12dfd08441b1d37b7083d6729f55d969ce27dc60fcf9df582bcbe24f5a9de546896fe83db841eb, 0x250bc896a35cb3d521ad9f149ffe8a531e4f75929ca060d11af14c109942374f1793228e95e40dcd1434f90c9285e44b10d6cf8a8f27bac90d78a6088bc99147))
                m = machine(mod, xmm={16: 0x5694b3029876aadfda58a2bc1c3a9a995e1c92769ffe8a53e1e0823023c27a0d65a471eaa78669c7e96861a42b4a59816d2c515eaf0e493bf0f0411832d238f5, 0: 0xb9a687da82aa98f34baeaa0c14b2bb25ddb6cc3ea6badd576fbeee7038c2ff8901c710a2cacb21bb93cf32d45cd343ed25d75506eedb661fb7df773880e38851})
                m.step(dec(mod, [98, 242, 126, 64, 39, 192]))
                self.assertEqual(m.k[0], model(0x5694b3029876aadfda58a2bc1c3a9a995e1c92769ffe8a53e1e0823023c27a0d65a471eaa78669c7e96861a42b4a59816d2c515eaf0e493bf0f0411832d238f5, 0xb9a687da82aa98f34baeaa0c14b2bb25ddb6cc3ea6badd576fbeee7038c2ff8901c710a2cacb21bb93cf32d45cd343ed25d75506eedb661fb7df773880e38851))
                m = machine(mod, xmm={25: 0x4e41471e61f87e1175afb5048966ebf79d1e22eab0d559ddc48c90d0d843c7c3ebfafeb6ffb235a913696c9c2720a38f3ad7da824e8f11756246486875fd7f5b, 3: 0x7fca318a5712751b2e5ab8ac05a2fc3ddceb3fceb433835f8b7bc6f062c40a813a0c4e12115491a3e89cd534bfe518c5972d5c566e759fe745bde3781d062709})
                m.step(dec(mod, [98, 242, 54, 64, 39, 235]))
                self.assertEqual(m.k[5], model(0x4e41471e61f87e1175afb5048966ebf79d1e22eab0d559ddc48c90d0d843c7c3ebfafeb6ffb235a913696c9c2720a38f3ad7da824e8f11756246486875fd7f5b, 0x7fca318a5712751b2e5ab8ac05a2fc3ddceb3fceb433835f8b7bc6f062c40a813a0c4e12115491a3e89cd534bfe518c5972d5c566e759fe745bde3781d062709))
    def test_anchors(self):
        for mod in MODULES:
            full = (1 << 512) - 1
            # both zero: every dword AND is zero, all 16 k bits set
            m = machine(mod, xmm={17: 0, 18: 0}, k={2: (1 << 64) - 1})
            m.step(dec(mod, [98, 178, 118, 64, 39, 210]))
            self.assertEqual(m.k[2], 0xFFFF)
            # both all-ones: no dword AND is zero, k cleared incl upper bits
            m = machine(mod, xmm={17: full, 18: full}, k={2: (1 << 64) - 1})
            m.step(dec(mod, [98, 178, 118, 64, 39, 210]))
            self.assertEqual(m.k[2], 0)
            # disjoint bits: AND zero in every dword
            m = machine(mod, xmm={17: full ^ (full >> 1), 18: full >> 1})
            m.step(dec(mod, [98, 178, 118, 64, 39, 210]))
            self.assertEqual(m.k[2], 0xFFFF)
            # overlap only in top dword 15: only k bit 15 clear
            m = machine(mod, xmm={17: 1 << (32 * 15), 18: 1 << (32 * 15)})
            m.step(dec(mod, [98, 178, 118, 64, 39, 210]))
            self.assertEqual(m.k[2], 0x7FFF)
            # overlap only in dword 0: only k bit 0 clear
            m = machine(mod, xmm={17: 0x80000000, 18: 0x80000000})
            m.step(dec(mod, [98, 178, 118, 64, 39, 210]))
            self.assertEqual(m.k[2], 0xFFFE)
if __name__ == "__main__": unittest.main()
