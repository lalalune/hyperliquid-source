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


# vgetexpss xmm1{k2}, xmm2, [rax] / vgetexpsd xmm1{k2}, xmm2, [rax]
SS = [0x62, 0xF2, 0x6D, 0x0A, 0x43, 0x08]
SS_Z = [0x62, 0xF2, 0x6D, 0x8A, 0x43, 0x08]
SS16 = [0x62, 0xF2, 0x6D, 0x0A, 0x43, 0x48, 0x04]   # [rax+16] disp8=4 x4
SSNEG = [0x62, 0xF2, 0x6D, 0x0A, 0x43, 0x48, 0xFC]  # [rax-16]
SS_SIB = [0x62, 0x32, 0x2D, 0x0F, 0x43, 0x0C, 0x01]  # xmm9{k7}, xmm10, [rcx+r8]
SS_LL1 = [0x62, 0xF2, 0x6D, 0x2A, 0x43, 0x08]
SS_LL2 = [0x62, 0xF2, 0x6D, 0x4A, 0x43, 0x08]
SS_ALIAS = [0x62, 0xF2, 0x75, 0x0A, 0x43, 0x08]  # xmm1{k2}, xmm1, [rax]
SD = [0x62, 0xF2, 0xED, 0x0A, 0x43, 0x08]
SD_Z = [0x62, 0xF2, 0xED, 0x8A, 0x43, 0x08]
SD16 = [0x62, 0xF2, 0xED, 0x0A, 0x43, 0x48, 0x02]   # [rax+16] disp8=2 x8
SDNEG = [0x62, 0xF2, 0xED, 0x0A, 0x43, 0x48, 0xFE]  # [rax-16]
SD_SIB = [0x62, 0x32, 0xAD, 0x0F, 0x43, 0x0C, 0x01]
SD_ALIAS = [0x62, 0xF2, 0xF5, 0x0A, 0x43, 0x08]

SRC1 = 0xAAAAAAAAAAAAAAAA2222222233333333
DEST = 0xDDDDDDDDDDDDDDDD111111110D15EA5E
SS_WANT = 0xAAAAAAAAAAAAAAAA222222223F800000  # exponent of 3.0 is 1.0
SD_WANT = 0xAAAAAAAAAAAAAAAA4008000000000000  # exponent of 8.0 is 3.0


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, SS)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetexpss", ("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | 2 << 12, 6, 4))
                self.assertEqual(dec(mod, SS_Z).cc, 2 | 2 << 12 | 1 << 15)
                self.assertEqual(dec(mod, SS_LL1).op, "vgetexpss")
                self.assertEqual(dec(mod, SS_LL2).op, "vgetexpss")
                row = dec(mod, SS16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                self.assertEqual(dec(mod, SSNEG).b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SS_SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("m", 1, 8, 1, 0, False), 10 | 7 << 12))
                row = dec(mod, SD)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetexpsd", ("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | 2 << 12, 6, 8))
                self.assertEqual(dec(mod, SD_Z).cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, SD16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                self.assertEqual(dec(mod, SDNEG).b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SD_SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("m", 1, 8, 1, 0, False), 10 | 7 << 12))
                for raw in ([0x62, 0xF2, 0x6D, 0x0A, 0x43, 0xCB],   # register src2
                            [0x62, 0xF2, 0xED, 0x0A, 0x43, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x43, 0x08],   # unmasked
                            [0x62, 0xF2, 0xED, 0x08, 0x43, 0x08],
                            [0x62, 0xF2, 0x6D, 0x88, 0x43, 0x08],   # z, no mask
                            [0x62, 0xF2, 0xED, 0x88, 0x43, 0x08],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x43, 0x08],   # L'L=11
                            [0x62, 0xF2, 0xED, 0x6A, 0x43, 0x08],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x43, 0x08],   # EVEX.b mem
                            [0x62, 0xF2, 0xED, 0x1A, 0x43, 0x08],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x43, 0x08],   # pp=00
                            [0x62, 0xF2, 0x6E, 0x0A, 0x43, 0x08],   # pp=F3
                            [0x62, 0xF2, 0x6F, 0x0A, 0x43, 0x08],   # pp=F2
                            [0x62, 0xF2, 0xEC, 0x0A, 0x43, 0x08],
                            [0x62, 0xF2, 0x69, 0x0A, 0x43, 0x08],   # EVEX.U=0
                            [0x62, 0xF2, 0xE9, 0x0A, 0x43, 0x08],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x43, 0x08],   # m-mmmm=0F
                            [0x62, 0xF3, 0x6D, 0x0A, 0x43, 0x08],   # m-mmmm=0F3A
                            [0x62, 0xF6, 0x6D, 0x0A, 0x43, 0x08],   # reserved P0
                            [0x62, 0xE2, 0x6D, 0x0A, 0x43, 0x08],   # dest xmm17
                            [0x62, 0xF2, 0x6D, 0x02, 0x43, 0x08],   # src1 above xmm15
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x43, 0x08],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x43, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute_ss(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    for raw, z in ((SS, 0), (SS_Z, 1)):
                        m = run(mod, raw, {1: DEST, 2: SRC1}, {0: 0x1000},
                                {0x1000: 0x40400000}, k={2: mask})
                        if mask & 1:
                            want = SS_WANT
                        elif z:
                            want = SRC1 & ~0xFFFFFFFF
                        else:
                            want = (SRC1 & ~0xFFFFFFFF) | 0x0D15EA5E
                        self.assertEqual(m.xmm[1], want, (mask, z))
                m = run(mod, SS16, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1010: 0x40400000}, k={2: 1})
                self.assertEqual(m.xmm[1], SS_WANT)
                m = run(mod, SSNEG, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: 0x40400000}, k={2: 1})
                self.assertEqual(m.xmm[1], SS_WANT)
                m = run(mod, SS_SIB, {9: DEST, 10: SRC1}, {1: 0x1000, 8: 0x10},
                        {0x1010: 0x40400000}, k={7: 1})
                self.assertEqual(m.xmm[9], SS_WANT)
                m = run(mod, SS_ALIAS, {1: SRC1}, {0: 0x1000},
                        {0x1000: 0x40400000}, k={2: 1})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x3F800000)
                # Native exponent table (mem32 bits -> low lane bits).
                for bits, lane in ((0x40400000, 0x3F800000), (0x3F800000, 0),
                                   (0xBF800000, 0), (0x00000000, 0xFF800000),
                                   (0x80000000, 0xFF800000), (0x7F800000, 0x7F800000),
                                   (0xFF800000, 0x7F800000), (0x7FC01234, 0x7FC01234),
                                   (0x7F801234, 0x7FC01234), (0xFF801234, 0xFFC01234),
                                   (0x00000001, 0xC3150000), (0x007FFFFF, 0xC2FE0000),
                                   (0x00800000, 0xC2FC0000), (0x7F7FFFFF, 0x42FE0000),
                                   (0x3DCCCCCD, 0xC0800000)):
                    m = run(mod, SS, {1: DEST, 2: SRC1}, {0: 0x1000},
                            {0x1000: bits}, k={2: 1})
                    self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | lane, hex(bits))

    def test_execute_sd(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    for raw, z in ((SD, 0), (SD_Z, 1)):
                        m = run(mod, raw, {1: DEST, 2: SRC1}, {0: 0x1000},
                                {0x1000: 0x4020000000000000}, k={2: mask})
                        if mask & 1:
                            want = SD_WANT
                        elif z:
                            want = SRC1 & ~0xFFFFFFFFFFFFFFFF
                        else:
                            want = (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x111111110D15EA5E
                        self.assertEqual(m.xmm[1], want, (mask, z))
                m = run(mod, SD16, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1010: 0x4020000000000000}, k={2: 1})
                self.assertEqual(m.xmm[1], SD_WANT)
                m = run(mod, SDNEG, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: 0x4020000000000000}, k={2: 1})
                self.assertEqual(m.xmm[1], SD_WANT)
                m = run(mod, SD_SIB, {9: DEST, 10: SRC1}, {1: 0x1000, 8: 0x10},
                        {0x1010: 0x4020000000000000}, k={7: 1})
                self.assertEqual(m.xmm[9], SD_WANT)
                m = run(mod, SD_ALIAS, {1: SRC1}, {0: 0x1000},
                        {0x1000: 0x4020000000000000}, k={2: 1})
                self.assertEqual(m.xmm[1],
                                 (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x4008000000000000)
                for bits, lane in ((0x4020000000000000, 0x4008000000000000),
                                   (0x3FF0000000000000, 0), (0xBFF0000000000000, 0),
                                   (0, 0xFFF0000000000000),
                                   (0x8000000000000000, 0xFFF0000000000000),
                                   (0x7FF0000000000000, 0x7FF0000000000000),
                                   (0xFFF0000000000000, 0x7FF0000000000000),
                                   (0x7FF8000000001234, 0x7FF8000000001234),
                                   (0x7FF0000000001234, 0x7FF8000000001234),
                                   (0xFFF0000000001234, 0xFFF8000000001234),
                                   (1, 0xC090C80000000000),
                                   (0x000FFFFFFFFFFFFF, 0xC08FF80000000000),
                                   (0x0010000000000000, 0xC08FF00000000000),
                                   (0x7FEFFFFFFFFFFFFF, 0x408FF80000000000),
                                   (0x3FB999999999999A, 0xC010000000000000)):
                    m = run(mod, SD, {1: DEST, 2: SRC1}, {0: 0x1000},
                            {0x1000: bits}, k={2: 1})
                    self.assertEqual(m.xmm[1],
                                     (SRC1 & ~0xFFFFFFFFFFFFFFFF) | lane, hex(bits))


if __name__ == "__main__":
    unittest.main()
