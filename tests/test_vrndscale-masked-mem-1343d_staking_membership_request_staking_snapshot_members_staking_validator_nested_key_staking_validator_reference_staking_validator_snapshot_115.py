import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFFFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vrndscaless xmm1{k2}, xmm2, [rax], imm8 (mem32 source)
def enc_ss(imm=0, z=0):
    return [0x62, 0xF3, 0x6D, 0x8A if z else 0x0A, 0x0A, 0x08, imm]
# vrndscalesd xmm1{k2}, xmm2, [rax], imm8 (mem64 source)
def enc_sd(imm=0, z=0):
    return [0x62, 0xF3, 0xED, 0x8A if z else 0x0A, 0x0B, 0x08, imm]
SS_Z16 = [0x62, 0xF3, 0x6D, 0x8A, 0x0A, 0x48, 0x04, 0x00]   # [rax+16] disp8=4 x4
SSNEG = [0x62, 0xF3, 0x6D, 0x0A, 0x0A, 0x48, 0xFC, 0x00]    # [rax-16]
SD_Z16 = [0x62, 0xF3, 0xED, 0x8A, 0x0B, 0x48, 0x02, 0x00]   # [rax+16] disp8=2 x8
SDNEG = [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0x48, 0xFE, 0x00]    # [rax-16]
SS_SIB = [0x62, 0x33, 0x2D, 0x0F, 0x0A, 0x0C, 0x01, 0x00]   # xmm9{k7}, xmm10, [rcx+r8]
SD_SIB = [0x62, 0x33, 0xAD, 0x0F, 0x0B, 0x0C, 0x01, 0x00]
SS_LL1 = [0x62, 0xF3, 0x6D, 0x2A, 0x0A, 0x08, 0x00]
SS_LL2 = [0x62, 0xF3, 0x6D, 0x4A, 0x0A, 0x08, 0x00]
SD_LL1 = [0x62, 0xF3, 0xED, 0x2A, 0x0B, 0x08, 0x00]
SS_ALIAS = [0x62, 0xF3, 0x75, 0x0A, 0x0A, 0x08, 0x00]  # xmm1{k2}, xmm1, [rax]
SD_ALIAS = [0x62, 0xF3, 0xF5, 0x0A, 0x0B, 0x08, 0x00]

SRC1 = 0xAAAAAAAAAAAAAAAA2222222240400000
DEST = 0xDDDDDDDDDDDDDDDD111111110D15EA5E
WANT_SS = 0xAAAAAAAAAAAAAAAA2222222240000000  # 1.5 rounded to 0 frac bits = 2.0
WANT_SD = 0xAAAAAAAAAAAAAAAA4000000000000000  # 1.5 rounded to 0 frac bits = 2.0


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, enc_ss(0x12))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrndscaless", ("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | 0x12 << 4 | 2 << 12, 7, 4))
                row = dec(mod, enc_sd(0x12))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrndscalesd", ("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | 0x12 << 4 | 2 << 12, 7, 8))
                self.assertEqual(dec(mod, enc_ss(z=1)).cc, 2 | 2 << 12 | 1 << 15)
                self.assertEqual(dec(mod, enc_sd(z=1)).cc, 2 | 2 << 12 | 1 << 15)
                self.assertEqual(dec(mod, SS_LL1).op, "vrndscaless")
                self.assertEqual(dec(mod, SS_LL2).op, "vrndscaless")
                self.assertEqual(dec(mod, SD_LL1).op, "vrndscalesd")
                row = dec(mod, SS_Z16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 8))
                self.assertEqual(dec(mod, SSNEG).b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SD_Z16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 8))
                self.assertEqual(dec(mod, SDNEG).b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SS_SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("m", 1, 8, 1, 0, False),
                                  10 | 7 << 12))
                row = dec(mod, SD_SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("m", 1, 8, 1, 0, False),
                                  10 | 7 << 12))
                for raw in ([0x62, 0xF3, 0x6D, 0x0A, 0x0A, 0xCB, 0x00],  # register src2
                            [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x08, 0x0A, 0x08, 0x00],  # unmasked
                            [0x62, 0xF3, 0xED, 0x08, 0x0B, 0x08, 0x00],
                            [0x62, 0xF3, 0x6D, 0x88, 0x0A, 0x08, 0x00],  # z, no mask
                            [0x62, 0xF3, 0xED, 0x88, 0x0B, 0x08, 0x00],
                            [0x62, 0xF3, 0x6D, 0x6A, 0x0A, 0x08, 0x00],  # L'L=11
                            [0x62, 0xF3, 0xED, 0x6A, 0x0B, 0x08, 0x00],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x0A, 0x08, 0x00],  # EVEX.b mem
                            [0x62, 0xF3, 0xED, 0x1A, 0x0B, 0x08, 0x00],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x0A, 0x08, 0x00],  # pp=00
                            [0x62, 0xF3, 0x6E, 0x0A, 0x0A, 0x08, 0x00],  # pp=F3
                            [0x62, 0xF3, 0x6F, 0x0A, 0x0A, 0x08, 0x00],  # pp=F2
                            [0x62, 0xF3, 0xEC, 0x0A, 0x0B, 0x08, 0x00],
                            [0x62, 0xF3, 0x69, 0x0A, 0x0A, 0x08, 0x00],  # EVEX.U=0
                            [0x62, 0xF3, 0xE9, 0x0A, 0x0B, 0x08, 0x00],
                            [0x62, 0xF3, 0xED, 0x0A, 0x0A, 0x08, 0x00],  # W1 opcode 0A
                            [0x62, 0xF3, 0x6D, 0x0A, 0x0B, 0x08, 0x00],  # W0 opcode 0B
                            [0x62, 0xF1, 0x6D, 0x0A, 0x0A, 0x08, 0x00],  # m-mmmm=0F
                            [0x62, 0xF0, 0x6D, 0x0A, 0x0A, 0x08, 0x00],  # m-mmmm=00
                            [0x62, 0xF2, 0x6D, 0x0A, 0x0A, 0x08, 0x00],  # m-mmmm=0F38
                            [0x62, 0xF7, 0x6D, 0x0A, 0x0A, 0x08, 0x00],  # reserved P0
                            [0x62, 0xF7, 0xED, 0x0A, 0x0B, 0x08, 0x00],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x08, 0x08, 0x00],  # opcode 08 ps
                            [0x62, 0xF3, 0xED, 0x0A, 0x09, 0x08, 0x00],  # opcode 09 pd
                            [0x62, 0xF3, 0x6D, 0x0A, 0x0C, 0x08, 0x00],  # opcode 0C
                            [0x62, 0xE3, 0x6D, 0x0A, 0x0A, 0x08, 0x00],  # dest xmm17
                            [0x62, 0xF3, 0x6D, 0x02, 0x0A, 0x08, 0x00],  # src1 above xmm15
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x0A, 0x08, 0x00],
                            [0x48, 0x62, 0xF3, 0x6D, 0x0A, 0x0A, 0x08, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    for z in (0, 1):
                        m = run(mod, enc_ss(0, z), {1: DEST, 2: SRC1}, {0: 0x1000},
                                {0x1000: 0x3FC00000}, k={2: mask})
                        if mask & 1:
                            want = WANT_SS
                        elif z:
                            want = SRC1 & ~0xFFFFFFFF
                        else:
                            want = (SRC1 & ~0xFFFFFFFF) | 0x0D15EA5E
                        self.assertEqual(m.xmm[1], want, ("ss", mask, z))
                        m = run(mod, enc_sd(0, z), {1: DEST, 2: SRC1}, {0: 0x1000},
                                {0x1000: 0x3FF8000000000000}, k={2: mask})
                        if mask & 1:
                            want = WANT_SD
                        elif z:
                            want = SRC1 & ~0xFFFFFFFFFFFFFFFF
                        else:
                            want = (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x111111110D15EA5E
                        self.assertEqual(m.xmm[1], want, ("sd", mask, z))
                # SNaN masked off is not quieted.
                m = run(mod, enc_ss(), {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1000: 0x7F801234}, k={2: 0})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x0D15EA5E)
                m = run(mod, enc_sd(), {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1000: 0x7FF0123456789ABC}, k={2: 0})
                self.assertEqual(m.xmm[1],
                                 (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x111111110D15EA5E)
                m = run(mod, SS_Z16, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1010: 0x3FC00000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT_SS)
                m = run(mod, SSNEG, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: 0x3FC00000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT_SS)
                m = run(mod, SD_Z16, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1010: 0x3FF8000000000000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT_SD)
                m = run(mod, SDNEG, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: 0x3FF8000000000000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT_SD)
                m = run(mod, SS_SIB, {9: DEST, 10: SRC1}, {1: 0x1000, 8: 0x10},
                        {0x1010: 0x3FC00000}, k={7: 1})
                self.assertEqual(m.xmm[9], WANT_SS)
                m = run(mod, SD_SIB, {9: DEST, 10: SRC1}, {1: 0x1000, 8: 0x10},
                        {0x1010: 0x3FF8000000000000}, k={7: 1})
                self.assertEqual(m.xmm[9], WANT_SD)
                m = run(mod, SS_ALIAS, {1: SRC1}, {0: 0x1000},
                        {0x1000: 0x3FC00000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT_SS)
                m = run(mod, SD_ALIAS, {1: SRC1}, {0: 0x1000},
                        {0x1000: 0x3FF8000000000000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT_SD)
                # Native vectors: (mem32 source, imm8, low lane).
                for b, imm, lane in ((1077936128, 0, 1077936128), (1077936128, 16, 1077936128), (1069547520, 0, 1073741824), (1069547520, 1, 1065353216), (1069547520, 2, 1073741824), (1069547520, 3, 1065353216), (3217031168, 0, 3221225472), (3217031168, 1, 3221225472), (3217031168, 2, 3212836864), (3217031168, 3, 3212836864), (1056964608, 0, 0), (3204448256, 0, 2147483648), (1061158912, 0, 1065353216), (1075838976, 0, 1073741824), (1080033280, 0, 1082130432), (1078523331, 32, 1078984704), (1078523331, 33, 1077936128), (1078523331, 34, 1078984704), (1078523331, 35, 1077936128), (3226006979, 32, 3226468352), (3226006979, 33, 3226468352), (3226006979, 34, 3225419776), (3226006979, 35, 3225419776), (1078523331, 240, 1078523392), (1078523331, 4, 1077936128), (1078523331, 5, 1077936128), (1078523331, 8, 1077936128), (1078523331, 12, 1077936128), (2139099700, 0, 2143294004), (2143294004, 0, 2143294004), (4286583348, 16, 4290777652), (2139095040, 0, 2139095040), (4286578688, 0, 4286578688), (0, 0, 0), (2147483648, 0, 2147483648), (1, 240, 0), (2147483649, 240, 2147483648), (8388607, 0, 0), (2139095039, 0, 2139095039), (4286578687, 0, 4286578687), (2139095039, 3, 2139095039), (1343554297, 0, 1343554297), (1036831949, 16, 0), (1036831949, 17, 0), (3184315597, 18, 2147483648), (65536, 240, 0), (1069547520, 0, 1073741824)):
                    m = run(mod, enc_ss(imm), {1: DEST, 2: SRC1},
                            {0: 0x1000}, {0x1000: b}, k={2: 1})
                    self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | lane,
                                     ("ss", hex(b), hex(imm)))
                # Native vectors: (mem64 source, imm8, low lane).
                for b, imm, lane in ((4613937818241073152, 0, 4613937818241073152), (4609434218613702656, 0, 4611686018427387904), (4609434218613702656, 1, 4607182418800017408), (4609434218613702656, 2, 4611686018427387904), (4609434218613702656, 3, 4607182418800017408), (13832806255468478464, 0, 13835058055282163712), (13832806255468478464, 1, 13835058055282163712), (13832806255468478464, 2, 13830554455654793216), (13832806255468478464, 3, 13830554455654793216), (4602678819172646912, 0, 0), (13826050856027422720, 0, 9223372036854775808), (4612811918334230528, 0, 4611686018427387904), (4615063718147915776, 0, 4616189618054758400), (4614256656552045848, 32, 4614500768194494464), (4614256656552045848, 33, 4613937818241073152), (13837628693406821656, 34, 13837309855095848960), (4614256656552045848, 240, 4614256676613128192), (4614256656552045848, 4, 4613937818241073152), (4614256656552045848, 8, 4613937818241073152), (9218888453225749180, 0, 9221140253039434428), (9221140253039434428, 0, 9221140253039434428), (9218868437227405312, 0, 9218868437227405312), (18442240474082181120, 0, 18442240474082181120), (0, 0, 0), (9223372036854775808, 0, 9223372036854775808), (1, 240, 0), (9223372036854775809, 240, 9223372036854775808), (9218868437227405311, 0, 9218868437227405311), (18442240474082181119, 0, 18442240474082181119), (9218868437227405311, 3, 9218868437227405311), (4756540486875873280, 0, 4756540486875873280), (4591870180066957722, 16, 0), (4591870180066957722, 17, 0), (4609434218613702656, 0, 4611686018427387904)):
                    m = run(mod, enc_sd(imm), {1: DEST, 2: SRC1},
                            {0: 0x1000}, {0x1000: b}, k={2: 1})
                    self.assertEqual(m.xmm[1],
                                     (SRC1 & ~0xFFFFFFFFFFFFFFFF) | lane,
                                     ("sd", hex(b), hex(imm)))


if __name__ == "__main__":
    unittest.main()
