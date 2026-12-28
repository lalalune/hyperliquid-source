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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vgetmantss xmm1, xmm2, xmm3, imm8 (EVEX.LIG.66.0F3A.W0
# 27 /r ib, native-verified; dest ModRM reg, src1
# EVEX.vvvv and imm8 packed in cc as src1 | imm8 << 4,
# src2 ModRM r/m)
def base(imm):
    return [0x62, 0xF3, 0x6D, 0x08, 0x27, 0xCB, imm]


HIGH = [0x62, 0x53, 0x2D, 0x08, 0x27, 0xDC, 9]
UPPER = (0x4640E400 << 96) | (0xC0E00000 << 64) | (0x43A68000 << 32)
# Native vectors (src2 low float32 bits, imm8, result
# low bits): all four intervals, exponent parity, 1.5
# boundary, sign/QNaN controls, zero/inf, NaN quieting,
# denormal normalization, ignored high imm8 bits.
VECTORS = [(0x40400000, 0, 0x3FC00000),
           (0x40400000, 1, 0x3F400000),
           (0x40400000, 2, 0x3F400000),
           (0x40400000, 3, 0x3F400000),
           (0x40A00000, 0, 0x3FA00000),
           (0x40A00000, 1, 0x3FA00000),
           (0x40A00000, 2, 0x3F200000),
           (0x40A00000, 3, 0x3FA00000),
           (0xC0400000, 0, 0xBFC00000),
           (0xC0400000, 1, 0xBF400000),
           (0xC0400000, 4, 0x3FC00000),
           (0xC0400000, 8, 0xFFC00000),
           (0xC0400000, 15, 0xFFC00000),
           (0x40C00000, 0, 0x3FC00000),
           (0x40C00000, 1, 0x3FC00000),
           (0x40C00000, 2, 0x3F400000),
           (0x40C00000, 3, 0x3F400000),
           (0x3FA00000, 1, 0x3FA00000),
           (0x3FA00000, 2, 0x3F200000),
           (0x3FE00000, 3, 0x3F600000),
           (0x40200000, 1, 0x3F200000),
           (0x40200000, 3, 0x3FA00000),
           (0xBF800000, 8, 0xFFC00000),
           (0x3F400000, 0, 0x3FC00000),
           (0x3F400000, 1, 0x3F400000),
           (0x3F400000, 3, 0x3F400000),
           (0x3F800000, 2, 0x3F000000),
           (0x3FC00000, 3, 0x3F400000),
           (0x40000000, 1, 0x3F000000),
           (0x40000000, 3, 0x3F800000),
           (0x00000000, 0, 0x3F800000),
           (0x80000000, 0, 0xBF800000),
           (0x80000000, 4, 0x3F800000),
           (0x80000000, 8, 0xBF800000),
           (0x80000000, 12, 0x3F800000),
           (0x7F800000, 0, 0x3F800000),
           (0xFF800000, 0, 0xBF800000),
           (0xFF800000, 4, 0x3F800000),
           (0xFF800000, 8, 0xFFC00000),
           (0x7F800001, 0, 0x7FC00001),
           (0x7FC12345, 12, 0x7FC12345),
           (0xFFC00000, 12, 0xFFC00000),
           (0xFF800001, 12, 0xFFC00001),
           (0x00000001, 0, 0x3F800000),
           (0x00000001, 1, 0x3F000000),
           (0x00000001, 3, 0x3F800000),
           (0x00000002, 1, 0x3F800000),
           (0x00000003, 0, 0x3FC00000),
           (0x00000003, 3, 0x3F400000),
           (0x00600000, 0, 0x3FC00000),
           (0x00600000, 1, 0x3F400000),
           (0x007FFFFF, 0, 0x3FFFFFFE),
           (0x007FFFFF, 1, 0x3F7FFFFE),
           (0x007FFFFF, 3, 0x3F7FFFFE),
           (0x40400000, 0x10, 0x3FC00000),
           (0x40400000, 0xD0, 0x3FC00000)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vgetmantss", ("x", 1), ("x", 3),
                                  2, 7, 16))
                row = dec(mod, base(9))
                self.assertEqual(row.cc, 2 | (9 << 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vgetmantss", ("x", 11), ("x", 12),
                                  10 | (9 << 4)))
                # L'L=01/10 ignored (LIG, native-valid)
                for p2 in (0x28, 0x48):
                    row = dec(mod, [0x62, 0xF3, 0x6D, p2,
                                    0x27, 0xCB, 0])
                    self.assertEqual(row.op, "vgetmantss")
                # L'L=11, EVEX.b SAE (native-valid),
                # memory src2 [rcx]/[rcx+16]/[rcx-16]
                # (native-valid, disp8 scaled by 4),
                # z (native #UD), aaa masked with/without
                # z (native-valid), EVEX.V'=0 (src1
                # xmm18), EVEX.R'=0 (dest xmm17), src2
                # xmm19, EVEX.W=1 (native-valid float64
                # sibling), pp none/F3/F2, m-mmmm
                # 0F/00, opcode 26/28, reserved EVEX
                # bits incl. EVEX.U=0, and a legacy
                # 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0x6D, 0x68, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x18, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x27, 0x09, 1],
                            [0x62, 0xF3, 0x6D, 0x08, 0x27, 0x49, 0x04, 2],
                            [0x62, 0xF3, 0x6D, 0x08, 0x27, 0x49, 0xFC, 3],
                            [0x62, 0xF3, 0x6D, 0x88, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x09, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x89, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x00, 0x27, 0xCB, 0],
                            [0x62, 0xE3, 0x6D, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xB3, 0x6D, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6C, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6F, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xF0, 0x6D, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x28, 0xCB, 0],
                            [0x62, 0xF3, 0x69, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xF7, 0x6D, 0x08, 0x27, 0xCB, 0],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x27, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x27, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for bits, imm, expected in VECTORS:
                with self.subTest(mod=mod.__name__,
                                  bits=hex(bits), imm=imm):
                    m = run(mod, base(imm),
                            {1: (1 << 128) - 1,
                             2: UPPER | 0x41100000, 3: bits})
                    self.assertEqual(m.xmm[1], UPPER | expected)
            with self.subTest(mod=mod.__name__, op="flags"):
                m = run(mod, base(0), {2: UPPER, 3: 0x40400000})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, base(0)))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], UPPER | 0x3FC00000)
            with self.subTest(mod=mod.__name__, op="high"):
                # xmm11, xmm10, xmm12, 9: src2 3.0 imm9
                # interval 1 + QNaN-if-negative, positive
                m = run(mod, HIGH,
                        {10: UPPER | 0x41100000, 12: 0x40400000})
                self.assertEqual(m.xmm[11], UPPER | 0x3F400000)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest aliases src1: bits 127:32 kept
                raw = [0x62, 0xF3, 0x6D, 0x08, 0x27, 0xD3, 0]
                m = run(mod, raw,
                        {2: UPPER | 0x41100000, 3: 0x40400000})
                self.assertEqual(m.xmm[2], UPPER | 0x3FC00000)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # dest aliases src2, src1 upper merged
                raw = [0x62, 0xF3, 0x6D, 0x08, 0x27, 0xDB, 0]
                m = run(mod, raw,
                        {2: UPPER | 0x41100000, 3: 0x40400000})
                self.assertEqual(m.xmm[3], UPPER | 0x3FC00000)


if __name__ == "__main__":
    unittest.main()
