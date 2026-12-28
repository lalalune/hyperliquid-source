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
    machine.k = [0] * 8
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


# vfixupimmss xmm1{k2}, xmm2, xmm3, 0 merging
# (EVEX.LIG.66.0F3A.W0 55 /r ib, aaa=k2,
# native-verified; dest ModRM reg, src1 EVEX.vvvv
# in cc low bits, src2 table ModRM r/m, imm8, aaa
# and z packed above src1 in cc)
CASE = [0x62, 0xF3, 0x6D, 0x0A, 0x55, 0xCB, 0x00]
# vfixupimmss xmm1{k2}{z}, xmm2, xmm3, 0 zeroing
ZERO = [0x62, 0xF3, 0x6D, 0x8A, 0x55, 0xCB, 0x00]
# vfixupimmss xmm11{k7}, xmm10, xmm12, 0 (high regs)
HIGH = [0x62, 0x53, 0x2D, 0x0F, 0x55, 0xDC, 0x00]
UPPER = (0x4640E400 << 96) | (0xC0E00000 << 64) | (0x43A68000 << 32)
DEST = 0x40490FDB
# Table bytes little-endian: byte0 0x10 (QNaN dest,
# SNaN src1), byte1 0x21 (zero src1, +1 quieted),
# byte2 0x53 (-inf -indef QNaN, +inf +inf),
# byte3 0x64 (negative finite -inf, positive signed inf)
TABLE = 0x64532110
VECTORS = [(0x7FC00001, DEST), (0xFFC12345, DEST),
           (0x7F800001, 0x7F800001), (0xFF800001, 0xFF800001),
           (0x00000000, 0x00000000), (0x80000000, 0x80000000),
           (0x3F800000, 0x7FC00000), (0x7F800000, 0x7F800000),
           (0xFF800000, 0xFFC00000), (0xBF800000, 0xFF800000),
           (0x00000001, 0x7F800000), (0x80000001, 0xFF800000),
           (0x40000000, 0x7F800000), (0xC0000000, 0xFF800000)]
# All 16 response codes (src1 +2.0, table byte3 high
# nibble = code, dest preset DEST, writemask bit0 set)
CODES = [DEST, 0x40000000, 0x7FC00000, 0xFFC00000,
         0xFF800000, 0x7F800000, 0x7F800000, 0x80000000,
         0, 0xBF800000, 0x3F800000, 0x3F000000, 0x42B40000,
         0x3FC90FDB, 0x7F7FFFFF, 0xFF7FFFFF]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vfixupimmss", ("x", 1), ("x", 3),
                                  2 | (2 << 12), 7, 16))
                row = dec(mod, ZERO)
                self.assertEqual(row.cc, 2 | (2 << 12) | (1 << 15))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vfixupimmss", ("x", 11), ("x", 12),
                                  10 | (7 << 12)))
                # imm8 packed above src1 in cc
                row = dec(mod, CASE[:-1] + [0xA5])
                self.assertEqual(row.cc,
                                 2 | (0xA5 << 4) | (2 << 12))
                # L'L=01/10 ignored (LIG, native-valid),
                # incl. zeroing L'L=10
                for p2 in (0x2A, 0x4A, 0xCA):
                    row = dec(mod, [0x62, 0xF3, 0x6D, p2,
                                    0x55, 0xCB, 0x00])
                    self.assertEqual(row.op, "vfixupimmss")
                # unmasked aaa=0 (native-valid) and z
                # with aaa=0 (native #UD), L'L=11,
                # EVEX.b SAE masked (native-valid) and
                # EVEX.b with memory (native #UD),
                # memory src2 [rcx]/[rcx+16] masked
                # (native-valid, disp8 scaled by 4),
                # EVEX.V'=0 (src1 xmm18), EVEX.R'=0
                # (dest xmm17), src2 xmm19, EVEX.W=1
                # (native-valid float64 sibling), pp
                # none/F3/F2, m-mmmm 0F/0F38/00, opcode
                # 54 (native-valid packed sibling)/56,
                # reserved EVEX bits incl. EVEX.U=0,
                # and a legacy 66 prefix or REX
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x88, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x6A, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x55, 0x09, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x55, 0x09, 0],
                            [0x62, 0xF3, 0x6D, 0x8A, 0x55, 0x49, 0x04, 0],
                            [0x62, 0xF3, 0x6D, 0x02, 0x55, 0xCB, 0],
                            [0x62, 0xE3, 0x6D, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xB3, 0x6D, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0x6F, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x69, 0x0A, 0x55, 0xCB, 0],
                            [0x62, 0xF7, 0x6D, 0x0A, 0x55, 0xCB, 0],
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x55, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x6D, 0x0A, 0x55, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for bits, expected in VECTORS:
                with self.subTest(mod=mod.__name__,
                                  bits=hex(bits)):
                    m = run(mod, CASE,
                            {1: DEST, 2: UPPER | bits, 3: TABLE},
                            k={2: 1})
                    self.assertEqual(m.xmm[1], UPPER | expected)
            for code, expected in enumerate(CODES):
                with self.subTest(mod=mod.__name__, code=code):
                    m = run(mod, CASE,
                            {1: DEST, 2: UPPER | 0x40000000,
                             3: code << 28}, k={2: 3})
                    self.assertEqual(m.xmm[1], UPPER | expected)
            # writemask bit0 clear: merging keeps dest
            # initial low, zeroing writes 0; src1 upper
            # lanes copied either way (native raw)
            for kv in (0, 2, 0xFE):
                with self.subTest(mod=mod.__name__, merge=kv):
                    m = run(mod, CASE,
                            {1: (0x33333333 << 96) | DEST,
                             2: UPPER | 0x40000000, 3: TABLE},
                            k={2: kv})
                    self.assertEqual(m.xmm[1], UPPER | DEST)
                with self.subTest(mod=mod.__name__, zero=kv):
                    m = run(mod, ZERO,
                            {1: (0x33333333 << 96) | DEST,
                             2: UPPER | 0x40000000, 3: TABLE},
                            k={2: kv})
                    self.assertEqual(m.xmm[1], UPPER)
            for kv in (1, 0xFF):
                with self.subTest(mod=mod.__name__, zero1=kv):
                    m = run(mod, ZERO,
                            {1: DEST, 2: UPPER | 0x40000000,
                             3: TABLE}, k={2: kv})
                    self.assertEqual(m.xmm[1],
                                     UPPER | 0x7F800000)
            with self.subTest(mod=mod.__name__, op="code2-payload"):
                m = run(mod, CASE, {1: DEST, 2: UPPER | 0x007FFFFF,
                                    3: 0x20000000}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0x7FFFFFFF)
            with self.subTest(mod=mod.__name__, op="imm8"):
                m = run(mod, CASE[:-1] + [0xFF],
                        {1: DEST, 2: UPPER | 0x7F800001, 3: TABLE},
                        k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0x7F800001)
            with self.subTest(mod=mod.__name__, op="flags"):
                m = run(mod, CASE, {1: DEST, 2: UPPER | 0x40000000,
                                    3: TABLE}, k={2: 1})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], UPPER | 0x7F800000)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH,
                        {11: DEST, 10: UPPER | 0x40000000,
                         12: TABLE}, k={7: 1})
                self.assertEqual(m.xmm[11], UPPER | 0x7F800000)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                raw = [0x62, 0xF3, 0x6D, 0x0A, 0x55, 0xD3, 0]
                m = run(mod, raw, {2: UPPER | 0x7FC00001, 3: TABLE},
                        k={2: 1})
                self.assertEqual(m.xmm[2], UPPER | 0x7FC00001)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                raw = [0x62, 0xF3, 0x6D, 0x0A, 0x55, 0xDB, 0]
                m = run(mod, raw,
                        {2: UPPER | 0x40000000, 3: TABLE},
                        k={2: 1})
                self.assertEqual(m.xmm[3], UPPER | 0x7F800000)


if __name__ == "__main__":
    unittest.main()
