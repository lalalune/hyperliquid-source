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
    machine.k = [0xFF] * 8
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


# masked vscalefss xmm1{k2}, xmm2, xmm3
# (EVEX.LIG.66.0F38.W0 2D /r, aaa=k2, native-verified;
# dest ModRM reg, src1 EVEX.vvvv, src2 ModRM r/m, and
# src1/aaa/z packed in cc as
# src1 | aaa << 12 | z << 15)
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x2D, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x2D, 0xDC]
HIGHZ = [0x62, 0x52, 0x2D, 0x8F, 0x2D, 0xDC]
UPPER = (0x4640E400 << 96) | (0xC0E00000 << 64) | (0x43A68000 << 32)
OLD = (0x33333333 << 96) | (0x22222222 << 64) | (0x11111111 << 32) | 0x0D15EA5E
# Native vectors with writemask bit 0 set (src1 low
# bits, src2 low bits, result low bits): floor
# exponent, overflow, denormal underflow ties,
# denormal src1, zero/inf specials, NaN
# priority/quieting.
VECTORS = [(0x40400000, 0x40000000, 0x41400000),
           (0x40400000, 0xBF800000, 0x3FC00000),
           (0x40400000, 0x3F666666, 0x40400000),
           (0x40400000, 0xBF666666, 0x3FC00000),
           (0x40400000, 0x4039999A, 0x41400000),
           (0x40400000, 0xC039999A, 0x3EC00000),
           (0x40400000, 0xBFC00000, 0x3F400000),
           (0x40400000, 0x3FC00000, 0x40C00000),
           (0xC0400000, 0x40000000, 0xC1400000),
           (0x3FC00000, 0x41200000, 0x44C00000),
           (0x3FC00000, 0xC1200000, 0x3AC00000),
           (0x7F7FFFFF, 0x3F800000, 0x7F800000),
           (0x7F7FFFFF, 0x00000000, 0x7F7FFFFF),
           (0x3F800000, 0x42FE0000, 0x7F000000),
           (0x3F800000, 0x43000000, 0x7F800000),
           (0x3FC00000, 0x42FE0000, 0x7F400000),
           (0x40000000, 0x42FE0000, 0x7F800000),
           (0x3F800000, 0xC2FC0000, 0x00800000),
           (0x3F800000, 0xC2FE0000, 0x00400000),
           (0x3F800000, 0xC3150000, 0x00000001),
           (0x3F800000, 0xC3160000, 0x00000000),
           (0x40400000, 0xC3160000, 0x00000002),
           (0x40A00000, 0xC3160000, 0x00000002),
           (0x40E00000, 0xC3160000, 0x00000004),
           (0x3F800000, 0xC3170000, 0x00000000),
           (0xBF800000, 0xC3160000, 0x80000000),
           (0xC0400000, 0xC3160000, 0x80000002),
           (0x00000001, 0x3F800000, 0x00000002),
           (0x00000001, 0xBF800000, 0x00000000),
           (0x00000001, 0xBF000000, 0x00000000),
           (0x007FFFFF, 0x3F800000, 0x00FFFFFE),
           (0x007FFFFF, 0x40000000, 0x017FFFFE),
           (0x00000000, 0x40A00000, 0x00000000),
           (0x80000000, 0x40A00000, 0x80000000),
           (0x00000000, 0x7F800000, 0xFFC00000),
           (0x80000000, 0x7F800000, 0xFFC00000),
           (0x00000000, 0xFF800000, 0x00000000),
           (0x80000000, 0xFF800000, 0x80000000),
           (0x7F800000, 0x40A00000, 0x7F800000),
           (0xFF800000, 0xC0A00000, 0xFF800000),
           (0x7F800000, 0xFF800000, 0xFFC00000),
           (0x7F800000, 0x7F800000, 0x7F800000),
           (0xFF800000, 0x7F800000, 0xFF800000),
           (0x40400000, 0x7F800000, 0x7F800000),
           (0xC0400000, 0x7F800000, 0xFF800000),
           (0x40400000, 0xFF800000, 0x00000000),
           (0xC0400000, 0xFF800000, 0x80000000),
           (0x7F800001, 0x40000000, 0x7FC00001),
           (0x7FC12345, 0x40000000, 0x7FC12345),
           (0xFF800001, 0x7F800000, 0xFFC00001),
           (0x40400000, 0x7F800001, 0x7FC00001),
           (0x40400000, 0x7FC12345, 0x7FC12345),
           (0x40400000, 0xFFC00000, 0xFFC00000),
           (0x7F800001, 0x7FC12345, 0x7FC00001),
           (0x7FC12345, 0x7F800001, 0x7FC12345),
           (0x7F800000, 0x7FC00000, 0x7FC00000),
           (0x00000000, 0x7FC00000, 0x7FC00000),
           (0x3F800000, 0x42FFCCCD, 0x7F000000),
           (0x3F800000, 0xC315E666, 0x00000000),
           (0x3F800000, 0x7149F2CA, 0x7F800000),
           (0x3F800000, 0xF149F2CA, 0x00000000),
           (0x3F800000, 0x00000001, 0x3F800000),
           (0x3F800000, 0x80000001, 0x3F000000),
           (0x3F800000, 0x80000000, 0x3F800000),
           (0x00800000, 0xBF800000, 0x00400000),
           (0x00800000, 0xC1B80000, 0x00000001),
           (0x00800000, 0xC1C00000, 0x00000000)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vscalefss", ("x", 1), ("x", 3),
                                  2 | (2 << 12), 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc,
                                 2 | (2 << 12) | (1 << 15))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vscalefss", ("x", 11), ("x", 12),
                                  10 | (7 << 12)))
                row = dec(mod, HIGHZ)
                self.assertEqual(row.cc,
                                 10 | (7 << 12) | (1 << 15))
                # L'L=01/10 ignored (LIG, native-valid),
                # merging and zeroing
                for p2 in (0x2A, 0x4A, 0xAA, 0xCA):
                    row = dec(mod, [0x62, 0xF2, 0x6D, p2,
                                    0x2D, 0xCB])
                    self.assertEqual(row.op, "vscalefss")
                    self.assertEqual(row.cc & 0x7000, 2 << 12)
                # unmasked (native-valid), z with aaa=0
                # (native #UD), EVEX.b SAE masked
                # (native-valid), memory src2 masked
                # [rcx]/[rcx+16]/[rcx-16] and zeroing
                # (native-valid, disp8 scaled by 4),
                # L'L=11 merging/zeroing (native #UD),
                # EVEX.V'=0 (src1 xmm18), EVEX.R'=0
                # (dest xmm17), src2 xmm19, EVEX.W=1
                # (native-valid float64 sibling), pp
                # none/F3/F2, m-mmmm 0F/00/0F3A, opcode
                # 2C (native-valid packed sibling)/2E,
                # reserved EVEX bits incl. EVEX.U=0,
                # and a legacy 66 prefix or REX before
                # EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x2D, 0x09],
                            [0x62, 0xF2, 0x6D, 0x89, 0x2D, 0x49, 0x04],
                            [0x62, 0xF2, 0x6D, 0x09, 0x2D, 0x49, 0xFC],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0xEA, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0x2D, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x2C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x2E, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0x2D, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x0A, 0x2D, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x2D, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x2D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for a_bits, b_bits, expected in VECTORS:
                for z in (0, 1):
                    with self.subTest(mod=mod.__name__,
                                      a=hex(a_bits), b=hex(b_bits),
                                      z=z):
                        m = run(mod, base(z),
                                {1: OLD, 2: UPPER | a_bits,
                                 3: b_bits}, k={2: 1})
                        self.assertEqual(m.xmm[1], UPPER | expected)
            # writemask bit 0 clear: merging keeps old
            # dest lane0, zeroing zeroes it; upper lanes
            # always from src1 (native-verified)
            for kval in (0, 2, 0xFE):
                for z, lane0 in ((0, 0x0D15EA5E), (1, 0)):
                    with self.subTest(mod=mod.__name__, k=kval, z=z):
                        m = run(mod, base(z),
                                {1: OLD, 2: UPPER | 0x40400000,
                                 3: 0x40000000}, k={2: kval})
                        self.assertEqual(m.xmm[1], UPPER | lane0)
            for kval in (3, 0xFF):
                for z in (0, 1):
                    with self.subTest(mod=mod.__name__, k=kval, z=z):
                        m = run(mod, base(z),
                                {1: OLD, 2: UPPER | 0x40400000,
                                 3: 0x40000000}, k={2: kval})
                        self.assertEqual(m.xmm[1],
                                         UPPER | 0x41400000)
            # masked-off SNaN src1 / indefinite-QNaN case
            for z, lane0 in ((0, 0x0D15EA5E), (1, 0)):
                m = run(mod, base(z),
                        {1: OLD, 2: UPPER | 0x7F800001,
                         3: 0x40000000}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | lane0)
                m = run(mod, base(z),
                        {1: OLD, 2: UPPER, 3: 0x7F800000},
                        k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | lane0)
            with self.subTest(mod=mod.__name__, op="flags"):
                m = run(mod, base(),
                        {1: OLD, 2: UPPER | 0x40400000,
                         3: 0x40000000}, k={2: 1})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, base()))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], UPPER | 0x41400000)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH,
                        {11: OLD, 10: UPPER | 0x40400000,
                         12: 0x40000000}, k={7: 1})
                self.assertEqual(m.xmm[11], UPPER | 0x41400000)
                m = run(mod, HIGHZ,
                        {11: OLD, 10: UPPER | 0x40400000,
                         12: 0x40000000}, k={7: 0})
                self.assertEqual(m.xmm[11], UPPER)
                m = run(mod, HIGH,
                        {11: OLD, 10: UPPER | 0x40400000,
                         12: 0x40000000}, k={7: 0})
                self.assertEqual(m.xmm[11], UPPER | 0x0D15EA5E)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                for z, kval, lane0 in ((0, 1, 0x41400000),
                                       (0, 0, 0x40400000),
                                       (1, 0, 0),
                                       (1, 1, 0x41400000)):
                    raw = [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A,
                           0x2D, 0xD3]
                    m = run(mod, raw,
                            {2: UPPER | 0x40400000, 3: 0x40000000},
                            k={2: kval})
                    self.assertEqual(m.xmm[2], UPPER | lane0)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                for z, kval, lane0 in ((0, 1, 0x41400000),
                                       (0, 0, 0x40000000),
                                       (1, 0, 0),
                                       (1, 1, 0x41400000)):
                    raw = [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A,
                           0x2D, 0xDB]
                    m = run(mod, raw,
                            {2: UPPER | 0x40400000, 3: 0x40000000},
                            k={2: kval})
                    self.assertEqual(m.xmm[3], UPPER | lane0)


if __name__ == "__main__":
    unittest.main()
