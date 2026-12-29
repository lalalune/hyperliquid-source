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


# vgetmantss xmm1{k2}, xmm2, [rax], imm8
SS = [0x62, 0xF3, 0x6D, 0x0A, 0x27, 0x08, 0x00]
SS_Z = [0x62, 0xF3, 0x6D, 0x8A, 0x27, 0x48, 0x04, 0x05]  # {z} [rax+16] disp8=4 x4, imm5
SSNEG = [0x62, 0xF3, 0x6D, 0x0A, 0x27, 0x48, 0xFC, 0x03]  # [rax-16], imm3
SS_SIB = [0x62, 0x33, 0x2D, 0x0F, 0x27, 0x0C, 0x01, 0x09]  # xmm9{k7}, xmm10, [rcx+r8], imm9
SS_LL1 = [0x62, 0xF3, 0x6D, 0x2A, 0x27, 0x08, 0x00]
SS_LL2 = [0x62, 0xF3, 0x6D, 0x4A, 0x27, 0x08, 0x00]
SS_ALIAS = [0x62, 0xF3, 0x75, 0x0A, 0x27, 0x08, 0x00]  # xmm1{k2}, xmm1, [rax], 0

SRC1 = 0xAAAAAAAAAAAAAAAA2222222233333333
DEST = 0xDDDDDDDDDDDDDDDD111111110D15EA5E
SS_WANT = 0xAAAAAAAAAAAAAAAA222222223FC00000  # mantissa of 3.0 is 1.5


def with_imm(raw, imm):
    return raw[:-1] + [imm]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, SS)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetmantss", ("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | 2 << 12, 7, 4))
                row = dec(mod, SS_Z)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  2 | 5 << 4 | 2 << 12 | 1 << 15, 8))
                self.assertEqual(dec(mod, SSNEG).b, ("m", 0, None, 1, -16, False))
                self.assertEqual(dec(mod, SSNEG).cc, 2 | 3 << 4 | 2 << 12)
                self.assertEqual(dec(mod, SS_LL1).op, "vgetmantss")
                self.assertEqual(dec(mod, SS_LL2).op, "vgetmantss")
                row = dec(mod, SS_SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("m", 1, 8, 1, 0, False),
                                  10 | 9 << 4 | 7 << 12))
                for raw in ([0x62, 0xF3, 0x6D, 0x0A, 0x27, 0xCB, 0x00],  # register src2
                            [0x62, 0xF3, 0x6D, 0x08, 0x27, 0x08, 0x00],  # unmasked
                            [0x62, 0xF3, 0x6D, 0x88, 0x27, 0x08, 0x00],  # z, no mask
                            [0x62, 0xF3, 0x6D, 0x6A, 0x27, 0x08, 0x00],  # L'L=11
                            [0x62, 0xF3, 0x6D, 0x1A, 0x27, 0x08, 0x00],  # EVEX.b mem
                            [0x62, 0xF3, 0x6C, 0x0A, 0x27, 0x08, 0x00],  # pp=00
                            [0x62, 0xF3, 0x6E, 0x0A, 0x27, 0x08, 0x00],  # pp=F3
                            [0x62, 0xF3, 0x6F, 0x0A, 0x27, 0x08, 0x00],  # pp=F2
                            [0x62, 0xF3, 0x69, 0x0A, 0x27, 0x08, 0x00],  # EVEX.U=0
                            [0x62, 0xF1, 0x6D, 0x0A, 0x27, 0x08, 0x00],  # m-mmmm=0F
                            [0x62, 0xF2, 0x6D, 0x0A, 0x27, 0x08, 0x00],  # m-mmmm=0F38
                            [0x62, 0xF7, 0x6D, 0x0A, 0x27, 0x08, 0x00],  # reserved P0
                            [0x62, 0xE3, 0x6D, 0x0A, 0x27, 0x08, 0x00],  # dest xmm17
                            [0x62, 0xF3, 0x6D, 0x02, 0x27, 0x08, 0x00],  # src1 above xmm15
                            [0x62, 0xF3, 0xED, 0x0A, 0x27, 0x08, 0x00],  # W=1 sibling
                            [0x62, 0xF3, 0x6D, 0x0A, 0x26, 0x08, 0x00],  # opcode 26
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x27, 0x08, 0x00],
                            [0x48, 0x62, 0xF3, 0x6D, 0x0A, 0x27, 0x08, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 0xFE, 0xFF):
                    for raw, z in ((SS, 0), (with_imm(SS_Z, 0), 1)):
                        addr = 0x1010 if z else 0x1000
                        m = run(mod, raw, {1: DEST, 2: SRC1}, {0: 0x1000},
                                {addr: 0x40400000}, k={2: mask})
                        if mask & 1:
                            want = SS_WANT
                        elif z:
                            want = SRC1 & ~0xFFFFFFFF
                        else:
                            want = (SRC1 & ~0xFFFFFFFF) | 0x0D15EA5E
                        self.assertEqual(m.xmm[1], want, (mask, z))
                m = run(mod, SS_Z, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1010: 0x40400000}, k={2: 1})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x3F400000)
                m = run(mod, SSNEG, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x0FF0: 0x40400000}, k={2: 1})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x3F400000)
                m = run(mod, SS_SIB, {9: DEST, 10: SRC1}, {1: 0x1000, 8: 0x10},
                        {0x1010: 0x40400000}, k={7: 1})
                self.assertEqual(m.xmm[9], (SRC1 & ~0xFFFFFFFF) | 0x3F400000)
                m = run(mod, SS_ALIAS, {1: SRC1}, {0: 0x1000},
                        {0x1000: 0x40400000}, k={2: 1})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x3FC00000)
                m = run(mod, SS, {1: DEST, 2: SRC1}, {0: 0x1000},
                        {0x1000: 0x7F801234}, k={2: 0})
                self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | 0x0D15EA5E)
                # Native table: (mem32 bits, imm8, low lane bits).
                for bits, imm, lane in (
                        (0x40400000, 0, 0x3FC00000), (0x40400000, 1, 0x3F400000),
                        (0x40400000, 2, 0x3F400000), (0x40400000, 3, 0x3F400000),
                        (0x40C00000, 0, 0x3FC00000), (0x40C00000, 1, 0x3FC00000),
                        (0x40C00000, 2, 0x3F400000), (0x40C00000, 3, 0x3F400000),
                        (0x3FA00000, 0, 0x3FA00000), (0x3FA00000, 1, 0x3FA00000),
                        (0x3FA00000, 2, 0x3F200000), (0x3FA00000, 3, 0x3FA00000),
                        (0x3FE00000, 0, 0x3FE00000), (0x3FE00000, 3, 0x3F600000),
                        (0x40000000, 1, 0x3F000000), (0x40000000, 3, 0x3F800000),
                        (0xC0400000, 0, 0xBFC00000), (0xC0400000, 4, 0x3FC00000),
                        (0xC0400000, 8, 0xFFC00000), (0xC0400000, 12, 0xFFC00000),
                        (0x00000000, 0, 0x3F800000), (0x00000000, 2, 0x3F800000),
                        (0x80000000, 0, 0xBF800000), (0x80000000, 4, 0x3F800000),
                        (0x80000000, 8, 0xBF800000), (0x80000000, 12, 0x3F800000),
                        (0x7F800000, 0, 0x3F800000), (0xFF800000, 0, 0xBF800000),
                        (0xFF800000, 4, 0x3F800000), (0xFF800000, 8, 0xFFC00000),
                        (0x7FC01234, 0, 0x7FC01234), (0x7F801234, 12, 0x7FC01234),
                        (0xFF801234, 8, 0xFFC01234),
                        (0x00000001, 0, 0x3F800000), (0x00000001, 1, 0x3F000000),
                        (0x007FFFFF, 0, 0x3FFFFFfe), (0x007FFFFF, 1, 0x3F7FFFFe),
                        (0x00800000, 0, 0x3F800000), (0x00800000, 2, 0x3F000000),
                        (0x7F7FFFFF, 0, 0x3FFFFFFF), (0x7F7FFFFF, 3, 0x3F7FFFFF),
                        (0x3DCCCCCD, 0, 0x3FCCCCCD), (0x3DCCCCCD, 2, 0x3F4CCCCD),
                        (0x40400000, 0xF0, 0x3FC00000),
                        (0x40400000, 0xFF, 0x3F400000)):
                    m = run(mod, with_imm(SS, imm), {1: DEST, 2: SRC1},
                            {0: 0x1000}, {0x1000: bits}, k={2: 1})
                    self.assertEqual(m.xmm[1], (SRC1 & ~0xFFFFFFFF) | lane,
                                     (hex(bits), imm))


if __name__ == "__main__":
    unittest.main()
