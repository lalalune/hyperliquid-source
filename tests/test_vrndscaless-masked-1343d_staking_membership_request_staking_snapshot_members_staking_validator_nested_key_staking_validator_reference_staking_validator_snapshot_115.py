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


# vrndscaless xmm1{k2}, xmm2, xmm3, imm8 (merging);
# z=1 gives the {z} zeroing form
def base(imm, z=0):
    return [0x62, 0xF3, 0x6D, 0x0A | (z << 7), 0x0A, 0xCB, imm]


HIGH = [0x62, 0x53, 0x2D, 0x0F, 0x0A, 0xDC, 0x23]   # xmm11{k7}, xmm10, xmm12, 0x23
HIGHZ = [0x62, 0x53, 0x2D, 0x8F, 0x0A, 0xDC, 0x23]  # xmm11{k7}{z}, xmm10, xmm12, 0x23
ALIAS1 = [0x62, 0xF3, 0x75, 0x0A, 0x0A, 0xCB, 0x20]  # xmm1{k2}, xmm1, xmm3, 0x20
ALIAS1Z = [0x62, 0xF3, 0x75, 0x8A, 0x0A, 0xCB, 0x20]
ALIAS2 = [0x62, 0xF3, 0x6D, 0x0A, 0x0A, 0xC9, 0x20]  # xmm1{k2}, xmm2, xmm1, 0x20
UPPER = (0x41100000 << 96) | (0xC1000000 << 64) | (0x40E00000 << 32)
OLD = 0xAAAAAAAA | (0x11111111 << 32) | (0x22222222 << 64) | (0x33333333 << 96)
# Native masked-on vectors (imm8, src2 low float32
# bits, result low bits): fraction bits imm8[7:4],
# mode imm8[1:0] (0 nearest-even, 1 floor, 2 ceil,
# 3 trunc), imm8[2] selects MXCSR (nearest-even
# default), imm8[3] SAE.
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
                row = dec(mod, base(0x10))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrndscaless", ("x", 1), ("x", 3),
                                  0x10 | (2 << 8) | (2 << 12), 7, 16))
                row = dec(mod, base(0x04, z=1))
                self.assertEqual(row.cc, 0x04 | (2 << 8) | (2 << 12) | (1 << 15))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 12), 0x23 | (10 << 8) | (7 << 12)))
                row = dec(mod, HIGHZ)
                self.assertEqual(row.cc, 0x23 | (10 << 8) | (7 << 12) | (1 << 15))
                # L'L=01/10 accepted as LIG, merging and zeroing
                for p2 in (0x2A, 0x4A, 0xAA, 0xCA):
                    row = dec(mod, [0x62, 0xF3, 0x6D, p2, 0x0A, 0xCB, 0x10])
                    self.assertEqual((row.op, row.cc),
                                     ("vrndscaless", 0x10 | (2 << 8) | (2 << 12) |
                                      ((p2 >> 7) << 15)))
                # unmasked aaa=0, z without mask, EVEX.b
                # register (SAE) and memory, L'L=11 merging
                # and zeroing, V'=0 (src1 xmm17), pp
                # none/F3/F2, W=1 opcode 0A, m-mmmm
                # 00/0F/0F38, opcode 08/09/0B, memory
                # src2, dest/src2 xmm17, EVEX.U=0,
                # legacy prefix/REX
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x88, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x0A, 0x08, 0x10],
                            [0x62, 0xF3, 0x6D, 0x6A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0xEA, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x75, 0x02, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6F, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0xED, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x08, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x09, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x0B, 0xCB, 0x10],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x0A, 0x08, 0x10],
                            [0x62, 0xF3, 0x6D, 0x8A, 0x0A, 0x48, 0x04, 0x10],
                            [0x62, 0xE3, 0x6D, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x62, 0xB3, 0x6D, 0x0A, 0x0A, 0xC9, 0x10],
                            [0x62, 0xF3, 0x69, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x0A, 0xCB, 0x10],
                            [0x48, 0x62, 0xF3, 0x6D, 0x0A, 0x0A, 0xCB, 0x10]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Masked-on native vectors, merging and
                # zeroing (src1 upper lanes copied)
                for imm8, bits, expected in VECTORS:
                    for z in (0, 1):
                        m = run(mod, base(imm8, z),
                                {1: OLD, 2: UPPER | 0x3F800000, 3: bits},
                                k={2: 1})
                        self.assertEqual(m.xmm[1], UPPER | expected,
                                         (imm8, bits, z))
                # Only writemask bit 0 matters; masked off
                # merging keeps old low lane, zeroing
                # clears it, upper lanes from src1 either
                # way (native, old dest 0xAAAAAAAA...)
                for wm in (0, 2, 0xFE):
                    m = run(mod, base(0x10), {1: OLD, 2: UPPER | 0x3F800000,
                                              3: 0x3F9E064B}, k={2: wm})
                    self.assertEqual(m.xmm[1], UPPER | 0xAAAAAAAA, wm)
                    m = run(mod, base(0x10, z=1), {1: OLD,
                                                   2: UPPER | 0x3F800000,
                                                   3: 0x3F9E064B}, k={2: wm})
                    self.assertEqual(m.xmm[1], UPPER, wm)
                for wm in (1, 3, 0xFF):
                    m = run(mod, base(0x10, z=1), {1: OLD,
                                                   2: UPPER | 0x3F800000,
                                                   3: 0x3F9E064B}, k={2: wm})
                    self.assertEqual(m.xmm[1], UPPER | 0x3F800000, wm)
                # SNaN masked off is not quieted
                for wm, z, low in ((0, 0, 0xAAAAAAAA), (0, 1, 0),
                                   (2, 0, 0xAAAAAAAA)):
                    m = run(mod, base(0, z), {1: OLD, 2: UPPER | 0x3F800000,
                                              3: 0x7F800001}, k={2: wm})
                    self.assertEqual(m.xmm[1], UPPER | low, (wm, z))
                # High registers, merging and zeroing
                m = run(mod, HIGH, {11: OLD, 10: UPPER | 0x3F800000,
                                    12: 0x3F9E064B}, k={7: 3})
                self.assertEqual(m.xmm[11], UPPER | 0x3F800000)
                m = run(mod, HIGHZ, {11: OLD, 10: UPPER | 0x3F800000,
                                     12: 0x3F9E064B}, k={7: 2})
                self.assertEqual(m.xmm[11], UPPER)
                # Dest aliasing src1 / src2, on and off
                m = run(mod, ALIAS1, {1: UPPER | 0x3F800000,
                                      3: 0x3F9E064B}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0x3FA00000)
                m = run(mod, ALIAS1, {1: UPPER | 0x3F800000,
                                      3: 0x3F9E064B}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | 0x3F800000)
                m = run(mod, ALIAS1Z, {1: UPPER | 0x3F800000,
                                       3: 0x3F9E064B}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER)
                m = run(mod, ALIAS2, {1: 0x3F9E064B,
                                      2: UPPER | 0x3F800000}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | 0x3FA00000)
                m = run(mod, ALIAS2, {1: 0x3F9E064B,
                                      2: UPPER | 0x3F800000}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | 0x3F9E064B)


if __name__ == "__main__":
    unittest.main()
