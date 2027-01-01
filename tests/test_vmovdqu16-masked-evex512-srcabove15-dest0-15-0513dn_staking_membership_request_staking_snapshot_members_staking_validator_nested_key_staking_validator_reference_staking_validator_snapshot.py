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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [4096, 4369, 4642, 4915, 5188, 5461, 5734, 6007, 6280, 6553, 6826, 7099, 7372, 7645, 7918, 8191, 8464, 8737, 9010, 9283, 9556, 9829, 10102, 10375, 10648, 10921, 11194, 11467, 11740, 12013, 12286, 12559]
OLD = [49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49162, 49163, 49164, 49165, 49166, 49167, 49168, 49169, 49170, 49171, 49172, 49173, 49174, 49175, 49176, 49177, 49178, 49179, 49180, 49181, 49182, 49183]
def model(src, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(src[lane] & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane] & 0xFFFF)
    return pack(out)
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 255, 74, 111, 209], 2, ('x', 17), 2, 6), ([98, 177, 255, 202, 111, 209], 2, ('x', 17), 10, 6), ([98, 17, 255, 207, 111, 255], 15, ('x', 31), 15, 6), ([98, 177, 255, 73, 111, 192], 0, ('x', 16), 1, 6), ([98, 49, 255, 75, 111, 204], 9, ('x', 20), 3, 6), ([98, 17, 255, 205, 111, 197], 8, ('x', 29), 13, 6), ([98, 177, 255, 78, 111, 251], 7, ('x', 19), 6, 6), ([98, 177, 255, 76, 111, 221], 3, ('x', 21), 4, 6), ([98, 49, 255, 74, 111, 230], 12, ('x', 22), 2, 6), ([98, 177, 255, 73, 111, 201], 1, ('x', 17), 1, 6), ([98, 145, 255, 73, 111, 232], 5, ('x', 24), 1, 6), ([98, 49, 255, 79, 111, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmovdqu16", ("x", a), b, 32, cc, size))
                base = [98, 177, 255, 74, 111, 209]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 241), (1, 161), (1, 185), (2, 254), (2, 253), (2, 252), (2, 127), (2, 251), (2, 135), (3, 106), (3, 42), (3, 10), (3, 90), (3, 66), (3, 72), (4, 110), (4, 112), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 4294901760, 1010580540]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1)})
                    m.step(dec(mod, [98, 177, 255, 74, 111, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1)})
                    m.step(dec(mod, [98, 177, 255, 202, 111, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 4294967295}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 255, 207, 111, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, OLD, 4294967295, 1))
                m = machine(mod, k={1: 1431655765}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 255, 73, 111, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, OLD, 1431655765, 0))
                m = machine(mod, k={3: 2863311530}, zmm={9: pack(OLD), 20: pack(SRC1)})
                m.step(dec(mod, [98, 49, 255, 75, 111, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, OLD, 2863311530, 0))
                m = machine(mod, k={5: 4294967295}, zmm={8: pack(OLD), 29: pack(SRC1)})
                m.step(dec(mod, [98, 17, 255, 205, 111, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, OLD, 4294967295, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 4294967295}, zmm={2: pack(OLD), 17: pack(SRC1)})
            m.step(dec(mod, [98, 177, 255, 74, 111, 209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, SRC1)
            self.assertEqual(m.zmm[2], pack(SRC1))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1)})
            m.step(dec(mod, [98, 177, 255, 74, 111, 209])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1)})
            m.step(dec(mod, [98, 177, 255, 202, 111, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 2147483648}, zmm={2: pack(OLD), 17: pack(SRC1)})
            m.step(dec(mod, [98, 177, 255, 74, 111, 209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, SRC1[31])
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
