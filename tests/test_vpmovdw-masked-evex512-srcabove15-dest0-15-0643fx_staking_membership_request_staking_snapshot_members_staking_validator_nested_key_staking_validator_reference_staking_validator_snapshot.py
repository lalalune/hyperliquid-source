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
def pack(vals, bits):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << bits) - 1)) << (bits * i)
    return out
SRC1 = [0, 1, 305419896, 4294967295, 65536, 4294901760, 32768, 4294934528, 2147483647, 2147483648, 2882400001, 65535, 65536, 32767, 3735928559, 4294967294]
SRC2 = [3, 65538, 131075, 196612, 262149, 327686, 393223, 458760, 524297, 589834, 655371, 720908, 786445, 851982, 917519, 983056]
SRC3 = [286331153, 572662306, 858993459, 1145324612, 1431655765, 1717986918, 2004318071, 2290649224, 2576980377, 2863311530, 3149642683, 3435973836, 3722304989, 4008636142, 305441741, 4275869814]
OLD = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967, 40968, 40969, 40970, 40971, 40972, 40973, 40974, 40975]
def model(s1, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(s1[lane] & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane] & 0xFFFF)
    return pack(out, 16)
GARBAGE = 0xDEADBEEFCAFEBABE << 256
class MaskedReg512SrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 51, 202], 2, ("x", 17), 2, 6), ([98, 226, 126, 202, 51, 202], 2, ("x", 17), 10, 6), ([98, 66, 126, 207, 51, 255], 15, ("x", 31), 15, 6), ([98, 226, 126, 73, 51, 192], 0, ("x", 16), 1, 6), ([98, 194, 126, 75, 51, 225], 9, ("x", 20), 3, 6), ([98, 66, 126, 205, 51, 232], 8, ("x", 29), 13, 6), ([98, 226, 126, 78, 51, 223], 7, ("x", 19), 6, 6), ([98, 226, 126, 76, 51, 235], 3, ("x", 21), 4, 6), ([98, 194, 126, 74, 51, 244], 12, ("x", 22), 2, 6), ([98, 226, 126, 73, 51, 201], 1, ("x", 17), 1, 6), ([98, 98, 126, 73, 51, 197], 5, ("x", 24), 1, 6), ([98, 194, 126, 79, 51, 194], 10, ("x", 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovdw", ("x", a), b, 16, cc, size))
                base = [98, 226, 126, 74, 51, 202]
                bad = []
                for idx, val in [(1, 162), (1, 242), (1, 225), (1, 224), (1, 227), (1, 230), (1, 234), (2, 254), (2, 124), (2, 125), (2, 127), (2, 122), (2, 110), (2, 62), (3, 10), (3, 2), (3, 106), (3, 90), (3, 66), (3, 72), (4, 0), (4, 255), (4, 50), (4, 52), (5, 17), (5, 81), (5, 145)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x00FF, 0xFF00, 0x3C3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD, 16) | GARBAGE, 17: pack(SRC1, 32)})
                    m.step(dec(mod, [98, 226, 126, 74, 51, 202]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD, 16) | GARBAGE, 17: pack(SRC1, 32)})
                    m.step(dec(mod, [98, 226, 126, 202, 51, 202]))
                    self.assertEqual(m.zmm[2], model(SRC1, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF}, zmm={15: pack(OLD, 16) | GARBAGE, 31: pack(SRC2, 32)})
                m.step(dec(mod, [98, 66, 126, 207, 51, 255]))
                self.assertEqual(m.zmm[15], model(SRC2, OLD, 0xFFFF, 1))
                m = machine(mod, k={1: 0x5555}, zmm={0: pack(OLD, 16) | GARBAGE, 16: pack(SRC3, 32)})
                m.step(dec(mod, [98, 226, 126, 73, 51, 192]))
                self.assertEqual(m.zmm[0], model(SRC3, OLD, 0x5555, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD, 16) | GARBAGE, 20: pack(SRC2, 32)})
                m.step(dec(mod, [98, 194, 126, 75, 51, 225]))
                self.assertEqual(m.zmm[9], model(SRC2, OLD, 0xAAAA, 0))
                m = machine(mod, k={5: 0xFFFF}, zmm={8: pack(OLD, 16) | GARBAGE, 29: pack(SRC3, 32)})
                m.step(dec(mod, [98, 66, 126, 205, 51, 232]))
                self.assertEqual(m.zmm[8], model(SRC3, OLD, 0xFFFF, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD, 16) | GARBAGE, 17: pack(SRC1, 32)})
            m.step(dec(mod, [98, 226, 126, 74, 51, 202]))
            lanes = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(16)]
            self.assertEqual(lanes, [0, 1, 0x5678, 0xFFFF, 0, 0, 0x8000, 0x8000, 0xFFFF, 0, 0xEF01, 0xFFFF, 0, 0x7FFF, 0xBEEF, 0xFFFE])
            self.assertEqual(m.zmm[2] >> 256, 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD, 16) | GARBAGE, 17: pack(SRC1, 32)})
            m.step(dec(mod, [98, 226, 126, 74, 51, 202])); self.assertEqual(m.zmm[2], pack(OLD, 16))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD, 16) | GARBAGE, 17: pack(SRC1, 32)})
            m.step(dec(mod, [98, 226, 126, 202, 51, 202])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x8000}, zmm={2: pack(OLD, 16) | GARBAGE, 17: pack(SRC1, 32)})
            m.step(dec(mod, [98, 226, 126, 74, 51, 202]))
            self.assertEqual((m.zmm[2] >> 240) & 0xFFFF, 0xFFFE)
            self.assertEqual(m.zmm[2] & ((1 << 240) - 1), pack(OLD, 16) & ((1 << 240) - 1))
            self.assertEqual(m.zmm[2] >> 256, 0)
if __name__ == "__main__": unittest.main()
