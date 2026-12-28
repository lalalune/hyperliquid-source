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
    machine.k = [1] * 8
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


# vrndscalesd xmm1{k2}, xmm2, xmm3, 0x10 merging
# (EVEX.LIG.66.0F3A.W1 0B /r ib, native-verified;
# dest ModRM reg, src1 EVEX.vvvv, src2 ModRM r/m,
# imm8 last)
CASE = [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0xCB, 0x10]
CASEZ = [0x62, 0xF3, 0xED, 0x8A, 0x0B, 0xCB, 0x10]  # xmm1{k2}{z}
# vrndscalesd xmm11{k7}, xmm10, xmm12, 0x23 (high)
HIGH = [0x62, 0x53, 0xAD, 0x0F, 0x0B, 0xDC, 0x23]
UPPER = 0x4074D00000000000 << 64
# Native vectors (imm8, src2 low float64 bits, result
# low bits): fraction bits imm8[7:4], mode imm8[1:0]
# (0 nearest-even, 1 floor, 2 ceil, 3 trunc), imm8[2]
# selects MXCSR (nearest-even default), imm8[3] SAE.
V = 0x3FF3C0CA428C59DD
VECTORS = [(0x00, V, 0x3FF0000000000000),
           (0x10, V, 0x3FF0000000000000),
           (0x20, V, 0x3FF4000000000000),
           (0x30, V, 0x3FF4000000000000),
           (0xF0, V, 0x3FF3C0C000000000),
           (0x01, V, 0x3FF0000000000000),
           (0x02, V, 0x4000000000000000),
           (0x03, V, 0x3FF0000000000000),
           (0x04, V, 0x3FF0000000000000),
           (0x08, V, 0x3FF0000000000000),
           (0x21, V, 0x3FF0000000000000),
           (0x23, V, 0x3FF0000000000000),
           (0x00, 0x4004000000000000, 0x4000000000000000),
           (0x00, 0x400C000000000000, 0x4010000000000000),
           (0x00, 0xC004000000000000, 0xC000000000000000),
           (0x00, 0xC00C000000000000, 0xC010000000000000),
           (0x00, 0xBFF3C0CA428C59DD, 0xBFF0000000000000),
           (0x01, 0xBFF3C0CA428C59DD, 0xC000000000000000),
           (0x02, 0xBFF3C0CA428C59DD, 0xBFF0000000000000),
           (0x03, 0xBFF3C0CA428C59DD, 0xBFF0000000000000),
           (0x10, 0x3FF4000000000000, 0x3FF0000000000000),
           (0x10, 0x3FFC000000000000, 0x4000000000000000),
           (0x00, 0x3FC4000000000000, 0x0000000000000000),
           (0x00, 0xBFD999999999999A, 0x8000000000000000),
           (0x00, 0x0000000000000000, 0x0000000000000000),
           (0x00, 0x8000000000000000, 0x8000000000000000),
           (0x00, 0x7FF0000000000000, 0x7FF0000000000000),
           (0x00, 0xFFF0000000000000, 0xFFF0000000000000),
           (0x00, 0x7FF8000000000000, 0x7FF8000000000000),
           (0x00, 0x7FF0000000000001, 0x7FF8000000000001),
           (0x00, 0x7FF8123456789ABC, 0x7FF8123456789ABC),
           (0x00, 0x7E37E43C8800759C, 0x7E37E43C8800759C),
           (0x02, 0x7FEFFFFFFFFFFFFF, 0x7FEFFFFFFFFFFFFF),
           (0xF2, 0x7FEFFFFFFFFFFFFF, 0x7FEFFFFFFFFFFFFF),
           (0x00, 0x0000000000000001, 0x0000000000000000),
           (0x00, 0x42700000000001F8, 0x4270000000000000),
           (0xF0, 0x42700000000001F8, 0x42700000000001F8),
           (0x00, 0x40FE240C00000000, 0x40FE241000000000)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vrndscalesd", ("x", 1), ("x", 3),
                                  2 | 0x10 << 4 | 2 << 12, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vrndscalesd", ("x", 11), ("x", 12),
                                  10 | 0x23 << 4 | 7 << 12))
                # L'L=01/10 ignored (LIG, native-valid),
                # merging and zeroing
                for p2 in (0x2A, 0x4A):
                    row = dec(mod, [0x62, 0xF3, 0xED, p2,
                                    0x0B, 0xCB, 0x10])
                    self.assertEqual((row.op, row.cc),
                                     ("vrndscalesd",
                                      2 | 0x10 << 4 | 2 << 12))
                row = dec(mod, CASEZ)
                self.assertEqual(row.cc,
                                 2 | 0x10 << 4 | 2 << 12 | 1 << 15)
                # unmasked aaa=0 (native-valid), z
                # without mask (native #UD), EVEX.b SAE
                # (native-valid) and EVEX.b with memory
                # (native #UD), masked memory src2
                # [rcx]/[rcx+32]/[rcx-32] (native-valid,
                # disp8 scaled by 8), L'L=11 (native
                # #UD), EVEX.V'=0 (src1
                # xmm18), EVEX.R'=0 (dest xmm17), src2
                # xmm19, EVEX.W=0, pp none/F3/F2,
                # m-mmmm 0F/0F38/00, opcode 08/09/0A,
                # reserved EVEX bits incl. EVEX.U=0, and
                # a legacy 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x08, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0xED, 0x88, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0xED, 0x1A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0xED, 0x1A, 0x0B, 0x08, 0x10],
                            [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0x09, 0x04],
                            [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0x49, 0x04, 0x04],
                            [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0x49, 0xFC, 0x04],
                            [0x62, 0xF3, 0xED, 0x6A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0xED, 0x02, 0x0B, 0xCB, 0x10],
                            [0x62, 0xE3, 0xED, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xB3, 0xED, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xB3, 0xED, 0x0A, 0x0B, 0xC9, 0x10],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0xEC, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF1, 0xED, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF2, 0xED, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF0, 0xED, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0xED, 0x0A, 0x08, 0xCB, 0x10],
                            [0x62, 0xF3, 0xED, 0x0A, 0x09, 0xCB, 0x10],
                            [0x62, 0xF3, 0xED, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0xE9, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF7, 0xED, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x0B, 0xCB, 0x10]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for imm8, bits, expected in VECTORS:
                with self.subTest(mod=mod.__name__, imm8=imm8,
                                  bits=hex(bits)):
                    raw = [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0xCB, imm8]
                    m = run(mod, raw,
                            {1: (1 << 128) - 1,
                             2: UPPER | 0x4022000000000000, 3: bits})
                    self.assertEqual(m.xmm[1], UPPER | expected)
            with self.subTest(mod=mod.__name__, op="flags"):
                m = run(mod, CASE, {2: UPPER, 3: V})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1],
                                 UPPER | 0x3FF0000000000000)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH,
                        {10: UPPER | 0x4022000000000000, 12: V})
                self.assertEqual(m.xmm[11],
                                 UPPER | 0x3FF0000000000000)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest aliases src1: upper qword kept
                raw = [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0xD3, 0x20]
                m = run(mod, raw,
                        {2: UPPER | 0x4022000000000000, 3: V})
                self.assertEqual(m.xmm[2],
                                 UPPER | 0x3FF4000000000000)
            with self.subTest(mod=mod.__name__, op="masked"):
                # merging keeps old dest low, zeroing
                # clears it, bits 127:64 from src1 in
                # every case; only writemask bit0 matters
                old = (0xBBBBBBBBBBBBBBBB << 64) | 0xAAAAAAAAAAAAAAAA
                src1 = UPPER | 0x4022000000000000
                for wm in (0, 2, 0xFE):
                    m = run(mod, CASE, {1: old, 2: src1, 3: V},
                            k={2: wm})
                    self.assertEqual(m.xmm[1],
                                     UPPER | 0xAAAAAAAAAAAAAAAA, wm)
                    m = run(mod, CASEZ, {1: old, 2: src1, 3: V},
                            k={2: wm})
                    self.assertEqual(m.xmm[1], UPPER, wm)
                for wm in (1, 3, 0xFF):
                    m = run(mod, CASE, {1: old, 2: src1, 3: V},
                            k={2: wm})
                    self.assertEqual(m.xmm[1],
                                     UPPER | 0x3FF0000000000000, wm)
                    m = run(mod, CASEZ, {1: old, 2: src1, 3: V},
                            k={2: wm})
                    self.assertEqual(m.xmm[1],
                                     UPPER | 0x3FF0000000000000, wm)
                # SNaN suppressed masked off, quieted on
                snan = [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0xCB, 0x00]
                m = run(mod, snan,
                        {1: old, 2: src1, 3: 0x7FF0000000000001},
                        k={2: 0})
                self.assertEqual(m.xmm[1],
                                 UPPER | 0xAAAAAAAAAAAAAAAA)
                m = run(mod, snan,
                        {1: old, 2: src1, 3: 0x7FF0000000000001},
                        k={2: 1})
                self.assertEqual(m.xmm[1],
                                 UPPER | 0x7FF8000000000001)
                # alias dest=src1 masked off merging keeps
                # src1 low lane
                raw = [0x62, 0xF3, 0xED, 0x0A, 0x0B, 0xD3, 0x20]
                m = run(mod, raw,
                        {2: UPPER | 0x4022000000000000, 3: V},
                        k={2: 0})
                self.assertEqual(m.xmm[2],
                                 UPPER | 0x4022000000000000)
                # high writemask k7 masked off
                m = run(mod, HIGH,
                        {11: old, 10: src1, 12: V}, k={7: 0})
                self.assertEqual(m.xmm[11],
                                 UPPER | 0xAAAAAAAAAAAAAAAA)


if __name__ == "__main__":
    unittest.main()
