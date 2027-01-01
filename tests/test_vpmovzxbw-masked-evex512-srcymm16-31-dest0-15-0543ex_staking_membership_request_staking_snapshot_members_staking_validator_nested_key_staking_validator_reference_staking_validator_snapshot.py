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
def pack_bytes(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def pack_words(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
SRC1 = [0, 1, 255, 128, 127, 171, 18, 239, 16, 240, 85, 170, 60, 195, 126, 129, 2, 3, 254, 129, 126, 186, 33, 254, 1, 15, 165, 90, 192, 12, 231, 24]
OLD = [49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49162, 49163, 49164, 49165, 49166, 49167, 49168, 49169, 49170, 49171, 49172, 49173, 49174, 49175, 49176, 49177, 49178, 49179, 49180, 49181, 49182, 49183]
def model(s, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1: out.append(s[lane] & 0xFF)
        elif z: out.append(0)
        else: out.append(old[lane] & 0xFFFF)
    return pack_words(out)
class MaskedReg512SrcYmmAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 125, 74, 48, 209], 2, ('x', 17), 2, 6), ([98, 178, 125, 202, 48, 209], 2, ('x', 17), 10, 6), ([98, 18, 125, 207, 48, 255], 15, ('x', 31), 15, 6), ([98, 178, 125, 73, 48, 192], 0, ('x', 16), 1, 6), ([98, 50, 125, 75, 48, 204], 9, ('x', 20), 3, 6), ([98, 18, 125, 205, 48, 197], 8, ('x', 29), 13, 6), ([98, 178, 125, 78, 48, 251], 7, ('x', 19), 6, 6), ([98, 178, 125, 76, 48, 221], 3, ('x', 21), 4, 6), ([98, 50, 125, 74, 48, 230], 12, ('x', 22), 2, 6), ([98, 178, 125, 73, 48, 201], 1, ('x', 17), 1, 6), ([98, 146, 125, 73, 48, 232], 5, ('x', 24), 1, 6), ([98, 50, 125, 79, 48, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovzxbw", ("x", a), b, 32, cc, size))
                base = [98, 178, 125, 74, 48, 209]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 179), (1, 176), (1, 186), (1, 182), (2, 253), (2, 124), (2, 126), (2, 127), (2, 109), (2, 121), (3, 42), (3, 10), (3, 106), (3, 82), (3, 72), (3, 66), (4, 0), (4, 255), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # upper 256 of source all-ones: only low 256 (32 bytes) may be read
                srcv = pack_bytes(SRC1) | (((1 << 256) - 1) << 256)
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 65535, 4294901760, 1010580540]:
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 17: srcv})
                    m.step(dec(mod, [98, 178, 125, 74, 48, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack_words(OLD), 17: srcv})
                    m.step(dec(mod, [98, 178, 125, 202, 48, 209]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 4294967295}, zmm={15: pack_words(OLD), 31: pack_bytes(SRC1)})
                m.step(dec(mod, [98, 18, 125, 207, 48, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, OLD, 4294967295, 1))
                m = machine(mod, k={1: 1431655765}, zmm={0: pack_words(OLD), 16: pack_bytes(SRC1)})
                m.step(dec(mod, [98, 178, 125, 73, 48, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, OLD, 1431655765, 0))
                m = machine(mod, k={3: 2863311530}, zmm={9: pack_words(OLD), 20: pack_bytes(SRC1)})
                m.step(dec(mod, [98, 50, 125, 75, 48, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, OLD, 2863311530, 0))
                m = machine(mod, k={5: 4294967295}, zmm={8: pack_words(OLD), 29: pack_bytes(SRC1)})
                m.step(dec(mod, [98, 18, 125, 205, 48, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, OLD, 4294967295, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 4294967295}, zmm={2: pack_words(OLD), 17: pack_bytes(SRC1)})
            m.step(dec(mod, [98, 178, 125, 74, 48, 209]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(32)]
            self.assertEqual(lanes, SRC1)
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 17: pack_bytes(SRC1)})
            m.step(dec(mod, [98, 178, 125, 74, 48, 209])); self.assertEqual(m.zmm[2], pack_words(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack_words(OLD), 17: pack_bytes(SRC1)})
            m.step(dec(mod, [98, 178, 125, 202, 48, 209])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 2147483648}, zmm={2: pack_words(OLD), 17: pack_bytes(SRC1)})
            m.step(dec(mod, [98, 178, 125, 74, 48, 209]))
            self.assertEqual((m.zmm[2] >> 496) & 0xFFFF, 24)
            self.assertEqual(m.zmm[2] & ((1 << 496) - 1), pack_words(OLD) & ((1 << 496) - 1))
if __name__ == "__main__": unittest.main()
