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
BITS = 16; LANES = 32; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [16384, 16581, 16778, 16975, 17172, 17369, 17566, 17763, 17960, 18157, 18354, 18551, 18748, 18945, 19142, 19339, 19536, 19733, 19930, 20127, 20324, 20521, 20718, 20915, 21112, 21309, 21506, 21703, 21900, 22097, 22294, 22491]
S2 = [8192, 8449, 8706, 8963, 9220, 9477, 9734, 9991, 10248, 10505, 10762, 11019, 11276, 11533, 11790, 12047, 12304, 12561, 12818, 13075, 13332, 13589, 13846, 14103, 14360, 14617, 14874, 15131, 15388, 15645, 15902, 16159]
OLD = [32768, 32899, 33030, 33161, 33292, 33423, 33554, 33685, 33816, 33947, 34078, 34209, 34340, 34471, 34602, 34733, 34864, 34995, 35126, 35257, 35388, 35519, 35650, 35781, 35912, 36043, 36174, 36305, 36436, 36567, 36698, 36829]
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            j = lane & 7
            src_lane = (lane & ~7) + (((imm >> (2 * j)) & 3) if j < 4 else j)
            out.append(s2[src_lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 225, 127, 74, 112, 204, 27], 17, ('x', 4), 434, 7), ([98, 225, 127, 202, 112, 204, 228], 17, ('x', 4), 3658, 7), ([98, 33, 127, 207, 112, 252, 78], 31, ('x', 20), 1263, 7), ([98, 225, 127, 73, 112, 192, 0], 16, ('x', 0), 1, 7), ([98, 129, 127, 74, 112, 207, 255], 17, ('x', 31), 4082, 7), ([98, 33, 127, 75, 112, 192, 99], 24, ('x', 16), 1587, 7), ([98, 65, 127, 205, 112, 201, 177], 25, ('x', 9), 2845, 7), ([98, 161, 127, 78, 112, 225, 45], 20, ('x', 17), 726, 7), ([98, 161, 127, 74, 112, 201, 39], 17, ('x', 17), 626, 7), ([98, 1, 127, 76, 112, 244, 153], 30, ('x', 28), 2452, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpshuflw", ("x", a), b, 64, cc, size))
                base = [98, 225, 127, 74, 112, 204, 27]
                bad = []
                for idx, val in [(1, 224), (1, 226), (1, 227), (1, 241), (2, 255), (2, 123), (2, 124), (2, 125), (2, 126), (2, 119), (2, 63), (2, 7), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 113), (4, 111), (4, 16), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591, 1099511627775, 252645135, 4042322160]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 127, 74, 112, 204, 27]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x1B), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x1B) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 225, 127, 202, 112, 204, 228]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0xE4), hex(mask))
                m = machine(mod, k={2: 0xb0b0b0b0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 161, 127, 74, 112, 201, 39]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xb0b0b0b0, 0, 0x27))
                m = machine(mod, k={5: 0xc0c0c0c0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 65, 127, 205, 112, 201, 177]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xc0c0c0c0, 1, 0xB1))
                m = machine(mod, k={7: 0xf0f0f0f0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 33, 127, 207, 112, 252, 78]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xf0f0f0f0, 1, 0x4E))
if __name__ == "__main__": unittest.main()
