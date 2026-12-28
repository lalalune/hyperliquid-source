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


# vfixupimmsd xmm1{k2}, xmm2, xmm3, 0x5a merging (EVEX.NDS.LIG
# .66.0F3A.W1 55 /r ib masked, native-verified; dest ModRM reg,
# src1 EVEX.vvvv, table ModRM r/m, imm8 last)
CASE = [0x62, 0xF3, 0xED, 0x0A, 0x55, 0xCB, 0x5A]
ZERO = [0x62, 0xF3, 0xED, 0x8A, 0x55, 0xCB, 0x5A]
# vfixupimmsd xmm11{k7}, xmm10, xmm12, 0x00 (high registers)
HIGH = [0x62, 0x53, 0xAD, 0x0F, 0x55, 0xDC, 0x00]
UPPER = 0x4074D00000000000 << 64
DEST = 0x4059000000000000
# Native vectors (src1 low float64 bits, table low 32 bits,
# result low bits, dest preset DEST, writemask k2 bit 0 set,
# imm8 in CASE does not change the result): token classes
# QNaN/SNaN/zero/+1/-inf/+inf/negative/positive select
# table nibbles 0-7.
VECTORS = [(0x4000000000000000, 0x00000000, DEST),
           (0x4000000000000000, 0x11111111, 0x4000000000000000),
           (0x4000000000000000, 0x22222222, 0x7FF8000000000000),
           (0x4000000000000000, 0x33333333, 0xFFF8000000000000),
           (0x4000000000000000, 0x44444444, 0xFFF0000000000000),
           (0x4000000000000000, 0x55555555, 0x7FF0000000000000),
           (0x4000000000000000, 0x66666666, 0x7FF0000000000000),
           (0x4000000000000000, 0x77777777, 0x8000000000000000),
           (0x4000000000000000, 0x88888888, 0x0000000000000000),
           (0x4000000000000000, 0x99999999, 0xBFF0000000000000),
           (0x4000000000000000, 0xAAAAAAAA, 0x3FF0000000000000),
           (0x4000000000000000, 0xBBBBBBBB, 0x3FE0000000000000),
           (0x4000000000000000, 0xCCCCCCCC, 0x4056800000000000),
           (0x4000000000000000, 0xDDDDDDDD, 0x3FF921FB54442D18),
           (0x4000000000000000, 0xEEEEEEEE, 0x7FEFFFFFFFFFFFFF),
           (0x4000000000000000, 0xFFFFFFFF, 0xFFEFFFFFFFFFFFFF),
           (0x7FF8000000000001, 0x76543210, DEST),
           (0x7FF0000000000001, 0x76543210, 0x7FF0000000000001),
           (0x8000000000000000, 0x76543210, 0xFFF8000000000000),
           (0x3FF0000000000000, 0x76543210, 0xFFF8000000000000),
           (0xFFF0000000000000, 0x76543210, 0xFFF0000000000000),
           (0x7FF0000000000000, 0x76543210, 0x7FF0000000000000),
           (0xBFF0000000000000, 0x76543210, 0xFFF0000000000000),
           (0x4000000000000000, 0x76543210, 0x8000000000000000),
           (0xFFF8000000000000, 0x0000000A, 0x3FF0000000000000),
           (0xFFF0000000000001, 0x000000A0, 0x3FF0000000000000),
           (0x0000000000000000, 0x00000A00, 0x3FF0000000000000),
           (0x0000000000000001, 0xA0000000, 0x3FF0000000000000),
           (0x8000000000000001, 0x0A000000, 0x3FF0000000000000),
           (0x000FFFFFFFFFFFFF, 0xA0000000, 0x3FF0000000000000),
           (0x3FEFFFFFFFFFFFFF, 0xA0000000, 0x3FF0000000000000),
           (0x3FF0000000000001, 0xA0000000, 0x3FF0000000000000),
           (0xBFE0000000000000, 0x0A000000, 0x3FF0000000000000),
           (0x7FF0000000000001, 0x22222222, 0x7FF8000000000001),
           (0xFFF8123456789ABC, 0x22222222, 0xFFF8123456789ABC),
           (0xBFF0000000000000, 0x66666666, 0xFFF0000000000000),
           (0x8000000000000000, 0x22222222, 0xFFF8000000000000),
           (0x3FF0000000000000, 0x22222222, 0x7FF8000000000000),
           (0x4000000000000000, 0x11111111, 0x4000000000000000)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vfixupimmsd", ("x", 1), ("x", 3),
                                  2 | 0x5A << 4 | 2 << 12, 7, 16))
                row = dec(mod, ZERO)
                self.assertEqual(row.cc,
                                 2 | 0x5A << 4 | 2 << 12 | 1 << 15)
                # every writemask aaa=k1-k7, merging and zeroing
                for aaa in range(1, 8):
                    for p2 in (0x08 | aaa, 0x88 | aaa):
                        row = dec(mod, [0x62, 0xF3, 0xED, p2,
                                        0x55, 0xCB, 0x5A])
                        self.assertEqual(row.cc & 0x7000, aaa << 12)
                        self.assertEqual(row.cc >> 15, p2 >> 7)
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vfixupimmsd", ("x", 11), ("x", 12),
                                  10 | 7 << 12))
                # L'L=01/10 ignored (LIG, native-valid),
                # merging and zeroing
                for p2 in (0x2A, 0x4A, 0xAA, 0xCA):
                    row = dec(mod, [0x62, 0xF3, 0xED, p2,
                                    0x55, 0xCB, 0x5A])
                    self.assertEqual(row.op, "vfixupimmsd")
                # unmasked aaa=0 (native-valid), z with
                # aaa=0 (native #UD), L'L=11 merging/zeroing,
                # EVEX.b SAE merging/zeroing (native-valid)
                # and EVEX.b with memory (native #UD),
                # memory table [rcx]/[rcx+64]/[rcx-64]
                # masked (native-valid, disp8 scaled by 8),
                # EVEX.V'=0 (src1 xmm18, native-valid),
                # EVEX.R'=0 (dest xmm17, native-valid),
                # table xmm19 (native-valid), EVEX.W=0
                # (native-valid masked float32 sibling),
                # pp none/F3/F2, m-mmmm 0F/0F38/00, opcode
                # 54 (native-valid masked packed sibling)
                # / 56 (native #UD), reserved EVEX bits
                # incl. EVEX.U=0, and a legacy 66 prefix
                # or REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x08, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xED, 0x88, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xED, 0x6A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xED, 0xEA, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xED, 0x1A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xED, 0x9A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xED, 0x1A, 0x55, 0x09, 0x00],
                            [0x62, 0xF3, 0xED, 0x0A, 0x55, 0x09, 0x00],
                            [0x62, 0xF3, 0xED, 0x0A, 0x55, 0x49, 0x08, 0x00],
                            [0x62, 0xF3, 0xED, 0x0A, 0x55, 0x49, 0xF8, 0x00],
                            [0x62, 0xF3, 0xED, 0x02, 0x55, 0xCB, 0x5A],
                            [0x62, 0xE3, 0xED, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xB3, 0xED, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xEC, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF1, 0xED, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF2, 0xED, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF0, 0xED, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xED, 0x0A, 0x54, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xED, 0x0A, 0x56, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xE9, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x62, 0xF7, 0xED, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x55, 0xCB, 0x5A],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x55, 0xCB, 0x5A]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for bits, table, expected in VECTORS:
                with self.subTest(mod=mod.__name__,
                                  bits=hex(bits),
                                  table=hex(table)):
                    m = run(mod, CASE,
                            {1: (0x2222222222222222 << 64) | DEST,
                             2: UPPER | bits,
                             3: (0xDEADBEEFDEADBEEF << 64) |
                                0xDEADBEEF00000000 | table},
                            k={2: 1})
                    self.assertEqual(m.xmm[1], UPPER | expected)
            # writemask bit 0 only (native): masked on gives
            # the response (+1.0), merging masked off keeps
            # the old dest low qword, zeroing masked off
            # writes +0.0; src1 upper qword copied always
            for kval in (0, 1, 2, 3, 0xFE, 0xFF, 0x8000, 0x8001):
                for raw, off in ((CASE, DEST), (ZERO, 0)):
                    with self.subTest(mod=mod.__name__, kval=kval,
                                      zero=raw is ZERO):
                        m = run(mod, raw,
                                {1: (0x2222222222222222 << 64) | DEST,
                                 2: UPPER | 0x4000000000000000,
                                 3: 0xAAAAAAAA}, k={2: kval})
                        want = 0x3FF0000000000000 if kval & 1 else off
                        self.assertEqual(m.xmm[1], UPPER | want)
            # response 0 masked on preserves dest even when
            # zeroing; masked off zeroing still writes +0.0
            with self.subTest(mod=mod.__name__, op="resp0-zero"):
                m = run(mod, ZERO, {1: DEST, 2: UPPER |
                        0x4000000000000000, 3: 0}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | DEST)
                m = run(mod, ZERO, {1: DEST, 2: UPPER |
                        0x4000000000000000, 3: 0}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER)
            with self.subTest(mod=mod.__name__, op="flags"):
                m = run(mod, CASE,
                        {1: DEST, 2: UPPER | 0x4000000000000000,
                         3: 0x11111111}, k={2: 1})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1],
                                 UPPER | 0x4000000000000000)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH,
                        {11: DEST,
                         10: UPPER | 0x3FF0000000000000,
                         12: 0x0000A000}, k={7: 1})
                self.assertEqual(m.xmm[11],
                                 UPPER | 0x3FF0000000000000)
                m = run(mod, HIGH,
                        {11: DEST,
                         10: UPPER | 0x3FF0000000000000,
                         12: 0x0000A000}, k={7: 0})
                self.assertEqual(m.xmm[11], UPPER | DEST)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # dest aliases src1, masked on response 0
                # keeps the old dest (= src1) low qword;
                # merging masked off keeps it too, zeroing
                # masked off writes +0.0 (native)
                for p2, kval, want in ((0x0A, 1, 0x4000000000000000),
                                        (0x0A, 0, 0x4000000000000000),
                                        (0x8A, 0, 0)):
                    raw = [0x62, 0xF3, 0xED, p2, 0x55, 0xD3, 0x00]
                    m = run(mod, raw,
                            {2: UPPER | 0x4000000000000000,
                             3: 0x00000000}, k={2: kval})
                    self.assertEqual(m.xmm[2], UPPER | want)
            with self.subTest(mod=mod.__name__, op="alias-table"):
                # dest aliases the table: masked on response
                # 10 (+1.0) for src1 2.0, merging masked off
                # keeps the old dest (= table) low qword,
                # zeroing masked off writes +0.0 (native)
                for p2, kval, want in ((0x0A, 1, 0x3FF0000000000000),
                                        (0x0A, 0, 0x00000000AAAAAAAA),
                                        (0x8A, 0, 0)):
                    raw = [0x62, 0xF3, 0xED, p2, 0x55, 0xDB, 0x00]
                    m = run(mod, raw,
                            {2: UPPER | 0x4000000000000000,
                             3: 0xAAAAAAAA}, k={2: kval})
                    self.assertEqual(m.xmm[3], UPPER | want)


if __name__ == "__main__":
    unittest.main()
