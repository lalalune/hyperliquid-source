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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
OLD = [18374966859414961920, 12297829382473034410, 1311768467463790320, 0, 18446744073709551615, 9223372036854775809, 1085102592571150095, 6148914691236517205]
SRC1 = [17361641481138401520, 14757395258967641292, 18364758544493064720, 18446744073709551615, 0, 9223372036854775807, 3689348814741910323, 12297829382473034410]
SRC2 = [14757395258967641292, 17361641481138401520, 1085102592571150095, 12297829382473034410, 6148914691236517205, 1, 6148914691236517205, 1311768467463790320]
def model(old, s1, s2, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            val = 0
            for bit in range(64):
                idx = (((old[lane] >> bit) & 1) << 2) | (((s1[lane] >> bit) & 1) << 1) | ((s2[lane] >> bit) & 1)
                val |= ((imm >> idx) & 1) << bit
            out.append(val)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedImm8Reg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 179, 245, 66, 37, 210, 150], 2, ('x', 18), 77074, 7), ([98, 179, 245, 194, 37, 210, 150], 2, ('x', 18), 77082, 7), ([98, 19, 133, 199, 37, 255, 255], 15, ('x', 31), 131071, 7), ([98, 179, 253, 65, 37, 192, 0], 0, ('x', 16), 257, 7), ([98, 51, 149, 67, 37, 204, 170], 9, ('x', 20), 87507, 7), ([98, 19, 221, 197, 37, 197, 85], 8, ('x', 29), 43853, 7), ([98, 179, 157, 70, 37, 251, 60], 7, ('x', 19), 31174, 7), ([98, 179, 141, 68, 37, 221, 129], 3, ('x', 21), 66532, 7), ([98, 51, 229, 66, 37, 230, 232], 12, ('x', 22), 119090, 7), ([98, 179, 245, 65, 37, 201, 254], 1, ('x', 17), 130321, 7), ([98, 147, 189, 69, 37, 232, 216], 5, ('x', 24), 110981, 7), ([98, 51, 133, 71, 37, 208, 180], 10, ('x', 16), 92663, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpternlogq", ("x", a), b, 8, cc, size))
                base = [98, 179, 245, 66, 37, 210, 150]
                bad = []
                for idx, val in [(1, 0xB2), (1, 0xA3), (1, 0xF3), (1, 0xB0), (2, 0x75), (2, 0xF4), (2, 0xF7), (2, 0xF1), (3, 0x02), (3, 0x40), (3, 0x4A), (3, 0x62), (3, 0x52), (3, 0x22), (4, 0x24), (4, 0x26), (4, 0x00), (5, 0x12), (5, 0x52), (5, 0x92)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0x00, 0xFF, 0x96, 0xAA, 0x55, 0xE8, 0xFE, 0x01, 0x80, 0x3C]:
                    raw = [98, 179, 245, 66, 37, 210, 150]; raw[6] = imm
                    for mask in [0, 255, 0xAA, 0x55, 0x81]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[2], model(OLD, SRC1, SRC2, mask, 0, imm), (hex(imm), hex(mask)))
                        self.assertEqual(m.xmm[2], model(OLD, SRC1, SRC2, mask, 0, imm) & ((1 << 128) - 1))
                        rawz = list(raw); rawz[3] |= 0x80
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                        m.step(dec(mod, rawz))
                        self.assertEqual(m.zmm[2], model(OLD, SRC1, SRC2, mask, 1, imm), (hex(imm), hex(mask)))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 19, 133, 199, 37, 255, 255]))
                self.assertEqual(m.zmm[15], model(OLD, SRC1, SRC1, 255, 1, 0xFF))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 179, 253, 65, 37, 192, 0]))
                self.assertEqual(m.zmm[0], model(OLD, SRC1, SRC1, 0x55, 0, 0x00))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 51, 149, 67, 37, 204, 170]))
                self.assertEqual(m.zmm[9], model(OLD, SRC1, SRC2, 0xAA, 0, 0xAA))
    def test_anchors(self):
        for mod in MODULES:
            # imm 0x96 = XOR of three operands; 0xFF all ones; 0xE8 = majority (A&B)|(A&C)|(B&C) truth table
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 37, 210, 150]))
            self.assertEqual(m.zmm[2], pack(OLD) ^ pack(SRC1) ^ pack(SRC2))
            raw = [98, 179, 245, 66, 37, 210, 150]; raw[6] = 0xFF
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, raw)); self.assertEqual(m.zmm[2], (1 << 512) - 1)
            raw = [98, 179, 245, 66, 37, 210, 150]; raw[6] = 0x00
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, raw)); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 37, 210, 150])); self.assertEqual(m.zmm[2], pack(OLD))
            rawz = [98, 179, 245, 194, 37, 210, 150]
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, rawz)); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 179, 245, 66, 37, 210, 150]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), OLD[7] ^ SRC1[7] ^ SRC2[7])
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
