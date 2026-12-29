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


# vrangess xmm1{k2}, xmm2, [rax], imm8 (mem32 second source)
def enc(imm, z=0):
    return [0x62, 0xF3, 0x6D, 0x8A if z else 0x0A, 0x51, 0x08, imm]
SS = enc(5)
SS_Z16 = [0x62, 0xF3, 0x6D, 0x8A, 0x51, 0x48, 0x04, 6]   # [rax+16] disp8=4 x4
SSNEG = [0x62, 0xF3, 0x6D, 0x0A, 0x51, 0x48, 0xFC, 3]   # [rax-16]
SS_SIB = [0x62, 0x33, 0x2D, 0x0F, 0x51, 0x0C, 0x01, 9]  # xmm9{k7}, xmm10, [rcx+r8]
SS_LL1 = [0x62, 0xF3, 0x6D, 0x2A, 0x51, 0x08, 5]
SS_LL2 = [0x62, 0xF3, 0x6D, 0x4A, 0x51, 0x08, 5]
SS_ALIAS = [0x62, 0xF3, 0x75, 0x0A, 0x51, 0x08, 5]  # xmm1{k2}, xmm1, [rax], 5

SRC1 = 0xAAAAAAAAAAAAAAAA2222222240400000  # low lane 3.0
DEST = 0xDDDDDDDDDDDDDDDD111111110D15EA5E
WANT = 0xAAAAAAAAAAAAAAAA2222222240400000  # imm8=5: max signed 3.0, selected sign


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, SS)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrangess", ("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | 5 << 4 | 2 << 12, 7, 4))
                self.assertEqual(dec(mod, enc(5, z=1)).cc, 2 | 5 << 4 | 2 << 12 | 1 << 15)
                self.assertEqual(dec(mod, SS_LL1).op, "vrangess")
                self.assertEqual(dec(mod, SS_LL2).op, "vrangess")
                row = dec(mod, SS_Z16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 8))
                self.assertEqual(dec(mod, SSNEG).b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SS_SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("m", 1, 8, 1, 0, False),
                                  10 | 9 << 4 | 7 << 12))
                for raw in ([0x62, 0xF3, 0x6D, 0x0A, 0x51, 0xCB, 5],   # register src2
                            [0x62, 0xF3, 0x6D, 0x08, 0x51, 0x08, 5],   # unmasked
                            [0x62, 0xF3, 0x6D, 0x88, 0x51, 0x08, 5],   # z, no mask
                            [0x62, 0xF3, 0x6D, 0x6A, 0x51, 0x08, 5],   # L'L=11
                            [0x62, 0xF3, 0x6D, 0x1A, 0x51, 0x08, 5],   # EVEX.b mem
                            [0x62, 0xF3, 0x6C, 0x0A, 0x51, 0x08, 5],   # pp=00
                            [0x62, 0xF3, 0x6E, 0x0A, 0x51, 0x08, 5],   # pp=F3
                            [0x62, 0xF3, 0x6F, 0x0A, 0x51, 0x08, 5],   # pp=F2
                            [0x62, 0xF3, 0x69, 0x0A, 0x51, 0x08, 5],   # EVEX.U=0
                            [0x62, 0xF3, 0xED, 0x0A, 0x51, 0x08, 5],   # W=1 vrangesd
                            [0x62, 0xF1, 0x6D, 0x0A, 0x51, 0x08, 5],   # m-mmmm=0F
                            [0x62, 0xF2, 0x6D, 0x0A, 0x51, 0x08, 5],   # m-mmmm=0F38
                            [0x62, 0xF0, 0x6D, 0x0A, 0x51, 0x08, 5],   # m-mmmm=00
                            [0x62, 0xF7, 0x6D, 0x0A, 0x51, 0x08, 5],   # reserved P0
                            [0x62, 0xF3, 0x6D, 0x0A, 0x50, 0x08, 5],   # opcode 50
                            [0x62, 0xE3, 0x6D, 0x0A, 0x51, 0x08, 5],   # dest xmm17
                            [0x62, 0xF3, 0x6D, 0x02, 0x51, 0x08, 5],   # src1 above xmm15
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x51, 0x08, 5],
                            [0x48, 0x62, 0xF3, 0x6D, 0x0A, 0x51, 0x08, 5]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    for z in (0, 1):
                        m = run(mod, enc(5, z), {1: DEST, 2: SRC1}, {0: 0x1000},
                                {0x1000: 0xC0000000}, k={2: mask})
                        if mask & 1:
                            want = WANT
                        elif z:
                            want = SRC1 & ~0xFFFFFFFF
                        else:
                            want = (SRC1 & ~0xFFFFFFFF) | 0x0D15EA5E
                        self.assertEqual(m.xmm[1], want, (mask, z))
                # SNaN src1 masked off is not quieted.
                m = run(mod, enc(12), {1: DEST, 2: (SRC1 & ~0xFFFFFFFF) | 0x7F801234},
                        {0: 0x1000}, {0x1000: 0x40400000}, k={2: 0})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x0D15EA5E)
                m = run(mod, SS_Z16, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1010: 0xC0000000}, k={2: 1})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0xC0000000)
                m = run(mod, SSNEG, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: 0xC0000000}, k={2: 1})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x40400000)
                m = run(mod, SS_SIB, {9: DEST, 10: SRC1}, {1: 0x1000, 8: 0x10},
                        {0x1010: 0xC0000000}, k={7: 1})
                self.assertEqual(m.xmm[9], (SRC1 & ~0xFFFFFFFF) | 0x40400000)
                m = run(mod, SS_ALIAS, {1: SRC1}, {0: 0x1000},
                        {0x1000: 0xC0000000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT)
                # imm8[7:4] ignored: 0xF5 behaves as 5.
                m = run(mod, enc(0xF5), {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1000: 0xC0000000}, k={2: 1})
                self.assertEqual(m.xmm[1], WANT)
                # Native vectors: (src1 low, mem32, imm8, low lane).
                for a, b, imm, lane in ((1077936128, 3221225472, 0, 1073741824),
                                   (1077936128, 3221225472, 1, 1077936128),
                                   (1077936128, 3221225472, 2, 1073741824),
                                   (1077936128, 3221225472, 3, 1077936128),
                                   (1077936128, 3221225472, 4, 3221225472),
                                   (1077936128, 3221225472, 5, 1077936128),
                                   (1077936128, 3221225472, 6, 3221225472),
                                   (1077936128, 3221225472, 7, 1077936128),
                                   (1077936128, 3221225472, 8, 1073741824),
                                   (1077936128, 3221225472, 9, 1077936128),
                                   (1077936128, 3221225472, 10, 1073741824),
                                   (1077936128, 3221225472, 11, 1077936128),
                                   (1077936128, 3221225472, 12, 3221225472),
                                   (1077936128, 3221225472, 13, 3225419776),
                                   (1077936128, 3221225472, 14, 3221225472),
                                   (1077936128, 3221225472, 15, 3225419776),
                                   (3231711232, 1082130432, 0, 3231711232),
                                   (3231711232, 1082130432, 1, 3229614080),
                                   (3231711232, 1082130432, 2, 3229614080),
                                   (3231711232, 1082130432, 3, 3231711232),
                                   (3231711232, 1082130432, 4, 3231711232),
                                   (3231711232, 1082130432, 5, 1082130432),
                                   (3231711232, 1082130432, 6, 1082130432),
                                   (3231711232, 1082130432, 7, 3231711232),
                                   (3231711232, 1082130432, 8, 1084227584),
                                   (3231711232, 1082130432, 9, 1082130432),
                                   (3231711232, 1082130432, 10, 1082130432),
                                   (3231711232, 1082130432, 11, 1084227584),
                                   (3231711232, 1082130432, 12, 3231711232),
                                   (3231711232, 1082130432, 13, 3229614080),
                                   (3231711232, 1082130432, 14, 3229614080),
                                   (3231711232, 1082130432, 15, 3231711232),
                                   (0, 2147483648, 0, 0),
                                   (0, 2147483648, 1, 0),
                                   (0, 2147483648, 2, 0),
                                   (0, 2147483648, 3, 0),
                                   (0, 2147483648, 4, 2147483648),
                                   (0, 2147483648, 5, 0),
                                   (0, 2147483648, 6, 2147483648),
                                   (0, 2147483648, 7, 0),
                                   (0, 2147483648, 8, 0),
                                   (0, 2147483648, 9, 0),
                                   (0, 2147483648, 10, 0),
                                   (0, 2147483648, 11, 0),
                                   (0, 2147483648, 12, 2147483648),
                                   (0, 2147483648, 13, 2147483648),
                                   (0, 2147483648, 14, 2147483648),
                                   (0, 2147483648, 15, 2147483648),
                                   (2139095040, 4286578688, 0, 2139095040),
                                   (2139095040, 4286578688, 1, 2139095040),
                                   (2139095040, 4286578688, 2, 2139095040),
                                   (2139095040, 4286578688, 3, 2139095040),
                                   (2139095040, 4286578688, 4, 4286578688),
                                   (2139095040, 4286578688, 5, 2139095040),
                                   (2139095040, 4286578688, 6, 4286578688),
                                   (2139095040, 4286578688, 7, 2139095040),
                                   (2139095040, 4286578688, 8, 2139095040),
                                   (2139095040, 4286578688, 9, 2139095040),
                                   (2139095040, 4286578688, 10, 2139095040),
                                   (2139095040, 4286578688, 11, 2139095040),
                                   (2139095040, 4286578688, 12, 4286578688),
                                   (2139095040, 4286578688, 13, 4286578688),
                                   (2139095040, 4286578688, 14, 4286578688),
                                   (2139095040, 4286578688, 15, 4286578688),
                                   (2139099700, 1077936128, 0, 2143294004),
                                   (2139099700, 1077936128, 1, 2143294004),
                                   (2139099700, 1077936128, 2, 2143294004),
                                   (2139099700, 1077936128, 3, 2143294004),
                                   (2139099700, 1077936128, 4, 2143294004),
                                   (2139099700, 1077936128, 5, 2143294004),
                                   (2139099700, 1077936128, 6, 2143294004),
                                   (2139099700, 1077936128, 7, 2143294004),
                                   (2139099700, 1077936128, 8, 2143294004),
                                   (2139099700, 1077936128, 9, 2143294004),
                                   (2139099700, 1077936128, 10, 2143294004),
                                   (2139099700, 1077936128, 11, 2143294004),
                                   (2139099700, 1077936128, 12, 2143294004),
                                   (2139099700, 1077936128, 13, 2143294004),
                                   (2139099700, 1077936128, 14, 2143294004),
                                   (2139099700, 1077936128, 15, 2143294004),
                                   (2143294004, 4290795128, 0, 2143294004),
                                   (2143294004, 4290795128, 1, 2143294004),
                                   (2143294004, 4290795128, 2, 2143294004),
                                   (2143294004, 4290795128, 3, 2143294004),
                                   (2143294004, 4290795128, 4, 2143294004),
                                   (2143294004, 4290795128, 5, 2143294004),
                                   (2143294004, 4290795128, 6, 2143294004),
                                   (2143294004, 4290795128, 7, 2143294004),
                                   (2143294004, 4290795128, 8, 2143294004),
                                   (2143294004, 4290795128, 9, 2143294004),
                                   (2143294004, 4290795128, 10, 2143294004),
                                   (2143294004, 4290795128, 11, 2143294004),
                                   (2143294004, 4290795128, 12, 4290777652),
                                   (2143294004, 4290795128, 13, 4290777652),
                                   (2143294004, 4290795128, 14, 4290777652),
                                   (2143294004, 4290795128, 15, 4290777652),):
                    m = run(mod, enc(imm), {1: DEST, 2: (SRC1 & ~0xFFFFFFFF) | a},
                            {0: 0x1000}, {0x1000: b}, k={2: 1})
                    self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | lane,
                                     (hex(a), hex(b), imm))


if __name__ == "__main__":
    unittest.main()
