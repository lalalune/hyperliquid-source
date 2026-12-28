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


# vrndscaless xmm1, xmm2, xmm3, 0x10 (EVEX.LIG.66.0F3A.W0
# 0A /r ib, native-verified; dest ModRM reg, src1
# EVEX.vvvv, src2 ModRM r/m, imm8 last)
CASE = [0x62, 0xF3, 0x6D, 0x08, 0x0A, 0xCB, 0x10]
# vrndscaless xmm11, xmm10, xmm12, 0x23 (high registers)
HIGH = [0x62, 0x53, 0x2D, 0x08, 0x0A, 0xDC, 0x23]
UPPER = (0x43A68000 << 96) | (0x435E0000 << 64) | (0x42DE0000 << 32)
# Native vectors (imm8, src2 low float32 bits, result
# low bits): fraction bits imm8[7:4], mode imm8[1:0]
# (0 nearest-even, 1 floor, 2 ceil, 3 trunc), imm8[2]
# selects MXCSR (nearest-even default), imm8[3] SAE.
VECTORS = [(0x00, 0x3F9E064B, 0x3F800000),
           (0x10, 0x3F9E064B, 0x3F800000),
           (0x20, 0x3F9E064B, 0x3FA00000),
           (0x30, 0x3F9E064B, 0x3FA00000),
           (0xF0, 0x3F9E064B, 0x3F9E0600),
           (0x01, 0x3F9E064B, 0x3F800000),
           (0x02, 0x3F9E064B, 0x40000000),
           (0x03, 0x3F9E064B, 0x3F800000),
           (0x04, 0x3F9E064B, 0x3F800000),
           (0x08, 0x3F9E064B, 0x3F800000),
           (0x21, 0x3F9E064B, 0x3F800000),
           (0x23, 0x3F9E064B, 0x3F800000),
           (0x00, 0x40200000, 0x40000000),
           (0x00, 0x40600000, 0x40800000),
           (0x00, 0xC0200000, 0xC0000000),
           (0x00, 0xC0600000, 0xC0800000),
           (0x00, 0xBF9E064B, 0xBF800000),
           (0x01, 0xBF9E064B, 0xC0000000),
           (0x02, 0xBF9E064B, 0xBF800000),
           (0x03, 0xBF9E064B, 0xBF800000),
           (0x10, 0x3FA00000, 0x3F800000),
           (0x10, 0x3FE00000, 0x40000000),
           (0x00, 0x3E200000, 0x00000000),
           (0x00, 0xBECCCCCD, 0x80000000),
           (0x00, 0x00000000, 0x00000000),
           (0x00, 0x80000000, 0x80000000),
           (0x00, 0x7F800000, 0x7F800000),
           (0x00, 0xFF800000, 0xFF800000),
           (0x00, 0x7FC00000, 0x7FC00000),
           (0x00, 0x7F800001, 0x7FC00001),
           (0x00, 0x7FC12345, 0x7FC12345),
           (0x00, 0x7149F2CA, 0x7149F2CA),
           (0x02, 0x7F7FFFFF, 0x7F7FFFFF),
           (0x00, 0x00000001, 0x00000000),
           (0x00, 0x47F12060, 0x47F12080)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vrndscaless", ("x", 1), ("x", 3),
                                  2 | 0x10 << 4, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vrndscaless", ("x", 11), ("x", 12),
                                  10 | 0x23 << 4))
                # L'L=01/10 ignored (LIG, native-valid)
                for p2 in (0x28, 0x48):
                    row = dec(mod, [0x62, 0xF3, 0x6D, p2,
                                    0x0A, 0xCB, 0x10])
                    self.assertEqual(row.op, "vrndscaless")
                # L'L=11, EVEX.b SAE (native-valid) and
                # EVEX.b with memory (native #UD),
                # memory src2 [rcx]/[rcx+16]/[rcx-16]
                # (native-valid, disp8 scaled by 4),
                # z (native #UD), aaa masked with/without
                # z (native-valid), EVEX.V'=0 (src1
                # xmm18), EVEX.R'=0 (dest xmm17), src2
                # xmm19, EVEX.W=1, pp none/F3/F2,
                # m-mmmm 0F/0F38/00, opcode 08/09/0B,
                # reserved EVEX bits incl. EVEX.U=0, and
                # a legacy 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0x6D, 0x68, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x18, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x18, 0x0A, 0x09, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x0A, 0x09, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x0A, 0x49, 0x04, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x0A, 0x49, 0xFC, 0x04],
                            [0x62, 0xF3, 0x6D, 0x88, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x09, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x89, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x00, 0x0A, 0xCB, 0x10],
                            [0x62, 0xE3, 0x6D, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xB3, 0x6D, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0xED, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6C, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6E, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6F, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF1, 0x6D, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF2, 0x6D, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF0, 0x6D, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x08, 0x08, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x08, 0x09, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x08, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0x69, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF7, 0x6D, 0x08, 0x0A, 0xCB, 0x10],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x0A, 0xCB, 0x10],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x0A, 0xCB, 0x10]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for imm8, bits, expected in VECTORS:
                with self.subTest(mod=mod.__name__, imm8=imm8,
                                  bits=hex(bits)):
                    raw = [0x62, 0xF3, 0x6D, 0x08, 0x0A, 0xCB, imm8]
                    m = run(mod, raw,
                            {1: (1 << 128) - 1,
                             2: UPPER | 0x3F800000, 3: bits})
                    self.assertEqual(m.xmm[1], UPPER | expected)
            with self.subTest(mod=mod.__name__, op="flags"):
                m = run(mod, CASE, {2: UPPER, 3: 0x3F9E064B})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], UPPER | 0x3F800000)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH,
                        {10: UPPER | 0x3F800000, 12: 0x3F9E064B})
                self.assertEqual(m.xmm[11], UPPER | 0x3F800000)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest aliases src1: upper dwords kept
                raw = [0x62, 0xF3, 0x6D, 0x08, 0x0A, 0xD3, 0x20]
                m = run(mod, raw, {2: UPPER | 0x3F800000,
                                   3: 0x3F9E064B})
                self.assertEqual(m.xmm[2], UPPER | 0x3FA00000)


if __name__ == "__main__":
    unittest.main()
