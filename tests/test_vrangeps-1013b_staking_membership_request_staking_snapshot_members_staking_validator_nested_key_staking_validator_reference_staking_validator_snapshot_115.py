import pathlib
import struct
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



# vrangeps xmm1, xmm2, xmm3, imm8
def base(imm):
    return [0x62, 0xF3, 0x6D, 0x08, 0x50, 0xCB, imm]


HIGH = [0x62, 0x53, 0x2D, 0x08, 0x50, 0xCB, 9]  # xmm9, xmm10, xmm11, 9
MEM = [0x62, 0xF3, 0x6D, 0x08, 0x50, 0x08, 1]  # xmm1, xmm2, [rax], 1
MEM16 = [0x62, 0xF3, 0x6D, 0x08, 0x50, 0x48, 0x01, 2]  # [rax+16], 2
SIB = [0x62, 0xB3, 0x6D, 0x08, 0x50, 0x0C, 0x01, 4]  # [rcx+r8], 4
ALIAS = [0x62, 0xF3, 0x75, 0x08, 0x50, 0xCB, 4]  # xmm1, xmm1, xmm3, 4


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<I", struct.pack("<f", value))[0] << (32 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrangeps", ("x", 1), ("x", 3), 0 | (2 << 8), 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9 | (10 << 8)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 1 | (2 << 8)))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | (2 << 8), 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 4 | (2 << 8)))
                # writemask, z, EVEX.b, L'L != 00, V'=0,
                # pp none/F3/F2, W=1 (vrangepd), m-mmmm
                # 00/0F/0F38, opcode 51 (vrangess),
                # dest/src2 xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF3, 0x6D, 0x09, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x88, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x18, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x28, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x48, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x68, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x00, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6C, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6F, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xF0, 0x6D, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xF2, 0x6D, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x51, 0xCB, 0],
                            [0x62, 0xE3, 0x6D, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xB3, 0x6D, 0x08, 0x50, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x50, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x50, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, src1 [1, 5, -3, -5], src2 [2, 4, -4, -2]
        src1 = pack([1.0, 5.0, -3.0, -5.0])
        src2 = pack([2.0, 4.0, -4.0, -2.0])
        cases = [(0, [1.0, 4.0, -4.0, -5.0]),
                 (1, [2.0, 5.0, -3.0, -2.0]),
                 (2, [1.0, 4.0, -3.0, -2.0]),
                 (3, [2.0, 5.0, -4.0, -5.0]),
                 (4, [1.0, 4.0, -4.0, -5.0]),
                 (8, [1.0, 4.0, 4.0, 5.0]),
                 (9, [2.0, 5.0, 3.0, 2.0]),
                 (12, [-1.0, -4.0, -4.0, -5.0]),
                 (15, [-2.0, -5.0, -4.0, -5.0]),
                 (0x10, [1.0, 4.0, -4.0, -5.0]),
                 (0xD0, [1.0, 4.0, -4.0, -5.0])]
        # Opposite-sign set: sign control separates from selection
        opp1 = pack([-1.0, 1.0, -5.0, 5.0])
        opp2 = pack([2.0, -2.0, 3.0, -3.0])
        opp = [(0, [-1.0, 2.0, -5.0, 3.0]),
               (1, [-2.0, 1.0, -3.0, 5.0]),
               (2, [-1.0, 1.0, -3.0, 3.0]),
               (4, [-1.0, -2.0, -5.0, -3.0]),
               (5, [2.0, 1.0, 3.0, 5.0]),
               (6, [-1.0, 1.0, 3.0, -3.0]),
               (7, [2.0, -2.0, -5.0, 5.0])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases:
                    m = run(mod, base(imm), {2: src1, 3: src2, 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                for imm, want in opp:
                    m = run(mod, base(imm), {2: opp1, 3: opp2})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                # Ties: negative wins min/min-abs, positive max/max-abs
                eq1 = pack([3.0, -3.0, 0.0, -0.0])
                eq2 = pack([-3.0, 3.0, -0.0, 0.0])
                m = run(mod, base(4), {2: eq1, 3: eq2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xC0400000, 0xC0400000, 0x80000000, 0x80000000]))
                m = run(mod, base(7), {2: eq1, 3: eq2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x40400000, 0x40400000, 0x00000000, 0x00000000]))
                # SNaN quieted sign-preserved, lone QNaN yields
                # other operand, inf/zero sign-controlled
                sp1 = pack_bits([0x7F800001, 0x7FC00000, 0x7F800000, 0x80000000])
                sp2 = pack_bits([0x40000000, 0x40000000, 0xFF800000, 0x00000000])
                m = run(mod, base(0), {2: sp1, 3: sp2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0x40000000, 0x7F800000, 0x80000000]))
                m = run(mod, base(12), {2: sp1, 3: sp2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0xC0000000, 0xFF800000, 0x80000000]))
                # Both QNaN yields src1 sign-controlled; negative
                # SNaN exempt from sign control
                both1 = pack_bits([0xFFC00001, 0xFF800001, 0x40000000, 0x7FC00001])
                both2 = pack_bits([0x7FC00002, 0x40000000, 0xFF800002, 0xFFC00002])
                m = run(mod, base(8), {2: both1, 3: both2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0xFFC00001, 0xFFC00002, 0x7FC00001]))
                m = run(mod, HIGH, {10: src1, 11: src2})
                self.assertEqual(m.xmm[9], pack([2.0, 5.0, 3.0, 2.0]))
                m = run(mod, MEM, {2: src1}, {0: 0x1000}, {0x1000: src2})
                self.assertEqual(m.xmm[1], pack([2.0, 5.0, -3.0, -2.0]))
                m = run(mod, MEM16, {2: src1}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5, 9.5, 9.5]),
                         0x1010: src2})
                self.assertEqual(m.xmm[1], pack([1.0, 4.0, -3.0, -2.0]))
                m = run(mod, ALIAS, {1: src1, 3: src2})
                self.assertEqual(m.xmm[1], pack([1.0, 4.0, -4.0, -5.0]))


if __name__ == "__main__":
    unittest.main()
