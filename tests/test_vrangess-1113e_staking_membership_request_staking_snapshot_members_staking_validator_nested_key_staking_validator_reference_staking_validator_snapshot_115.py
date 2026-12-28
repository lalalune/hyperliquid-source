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



# vrangess xmm1, xmm2, xmm3, imm8
def base(imm):
    return [0x62, 0xF3, 0x6D, 0x08, 0x51, 0xCB, imm]


HIGH = [0x62, 0x53, 0x2D, 0x08, 0x51, 0xCB, 9]  # xmm9, xmm10, xmm11, 9
ALIAS1 = [0x62, 0xF3, 0x75, 0x08, 0x51, 0xCB, 4]  # xmm1, xmm1, xmm3, 4
ALIAS2 = [0x62, 0xF3, 0x6D, 0x08, 0x51, 0xC9, 4]  # xmm1, xmm2, xmm1, 4
UPPER = [0x40E00000, 0xC1000000, 0x41100000]  # src1 lanes 7.0, -8.0, 9.0


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


def src1_of(low):
    return pack_bits([low] + UPPER)


def want(low):
    return pack_bits([low] + UPPER)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrangess", ("x", 1), ("x", 3), 0 | (2 << 8), 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9 | (10 << 8)))
                # L'L=01/10 accepted as LIG
                for p2 in (0x28, 0x48):
                    row = dec(mod, [0x62, 0xF3, 0x6D, p2, 0x51, 0xCB, 5])
                    self.assertEqual((row.op, row.cc), ("vrangess", 5 | (2 << 8)))
                # writemask, z, EVEX.b, L'L=11, V'=0,
                # pp none/F3/F2, W=1 (vrangesd), m-mmmm
                # 00/0F, opcode 50 (vrangeps), memory
                # src2, dest/src2 xmm17, EVEX.U=0,
                # legacy prefix/REX
                for raw in ([0x62, 0xF3, 0x6D, 0x09, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x88, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x18, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x68, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x00, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6C, 0x08, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x08, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6F, 0x08, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x08, 0x51, 0xCB, 0],
                            [0x62, 0xF0, 0x6D, 0x08, 0x51, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x08, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x51, 0x08, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x51, 0x48, 0x04, 0],
                            [0x62, 0xE3, 0x6D, 0x08, 0x51, 0xCB, 0],
                            [0x62, 0xB3, 0x6D, 0x08, 0x51, 0xC9, 0],
                            [0x62, 0xF3, 0x69, 0x08, 0x51, 0xCB, 0],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x51, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x51, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors (low f32; src1 upper lanes
        # 7.0/-8.0/9.0 must be copied to dest)
        cases = [
            # (src1, src2, imm, want)
            (0x3F800000, 0x40000000, 0, 0x3F800000),   # 1, 2 min
            (0x3F800000, 0x40000000, 1, 0x40000000),   # max
            (0x3F800000, 0x40000000, 2, 0x3F800000),   # min-mag
            (0x3F800000, 0x40000000, 3, 0x40000000),   # max-mag
            (0x3F800000, 0x40000000, 12, 0xBF800000),  # forced negative
            (0x40A00000, 0x40800000, 0, 0x40800000),   # 5, 4
            (0x40A00000, 0x40800000, 1, 0x40A00000),
            (0xC0400000, 0xC0800000, 0, 0xC0800000),   # -3, -4
            (0xC0400000, 0xC0800000, 1, 0xC0400000),
            (0xC0400000, 0xC0800000, 2, 0xC0400000),
            (0xC0400000, 0xC0800000, 3, 0xC0800000),
            (0xC0400000, 0xC0800000, 8, 0x40800000),   # forced positive
            (0xC0400000, 0xC0800000, 9, 0x40400000),
            (0xC0A00000, 0xC0000000, 0, 0xC0A00000),   # -5, -2
            (0xC0A00000, 0xC0000000, 1, 0xC0000000),
            # Opposite signs: sign control vs selection
            (0xBF800000, 0x40000000, 0, 0xBF800000),   # -1, 2 sign of src1
            (0xBF800000, 0x40000000, 1, 0xC0000000),
            (0xBF800000, 0x40000000, 4, 0xBF800000),   # keep selected
            (0xBF800000, 0x40000000, 5, 0x40000000),
            (0x40A00000, 0xC0400000, 0, 0x40400000),   # 5, -3 sign of src1
            (0x40A00000, 0xC0400000, 4, 0xC0400000),
            (0x40A00000, 0xC0400000, 6, 0xC0400000),
            (0x40A00000, 0xC0400000, 7, 0x40A00000),
            # Ties: negative wins min/min-abs under
            # keep-sign, positive wins max/max-abs
            (0x40400000, 0xC0400000, 0, 0x40400000),   # sign of src1 (+)
            (0x40400000, 0xC0400000, 4, 0xC0400000),
            (0x40400000, 0xC0400000, 5, 0x40400000),
            (0x40400000, 0xC0400000, 6, 0xC0400000),
            (0x40400000, 0xC0400000, 7, 0x40400000),
            (0xC0400000, 0x40400000, 4, 0xC0400000),
            (0xC0400000, 0x40400000, 5, 0x40400000),
            # Signed zero
            (0x00000000, 0x80000000, 4, 0x80000000),
            (0x00000000, 0x80000000, 5, 0x00000000),
            (0x80000000, 0x00000000, 0, 0x80000000),
            (0x80000000, 0x00000000, 8, 0x00000000),
            # SNaN quieted sign-preserved, exempt
            # from sign control
            (0x7F800001, 0x40000000, 0, 0x7FC00001),
            (0x7F800001, 0x40000000, 12, 0x7FC00001),
            (0x40000000, 0xFF800001, 8, 0xFFC00001),
            # Lone QNaN yields other operand
            # sign-controlled; two QNaNs yield src1
            (0x7FC00000, 0x40000000, 0, 0x40000000),
            (0x7FC00000, 0x40000000, 12, 0xC0000000),
            (0xC0000000, 0xFFC00002, 8, 0x40000000),
            (0xFFC00001, 0x7FC00002, 0, 0xFFC00001),
            (0xFFC00001, 0x7FC00002, 8, 0x7FC00001),
            # Infinity, sign-controlled
            (0x7F800000, 0xFF800000, 0, 0x7F800000),
            (0x7F800000, 0xFF800000, 4, 0xFF800000),
            (0xFF800000, 0x40000000, 1, 0xC0000000),
            (0xFF800000, 0x40000000, 8, 0x7F800000),
            # High imm8 bits ignored
            (0xC0400000, 0xC0800000, 0x10, 0xC0800000),
            (0xC0400000, 0xC0800000, 0x50, 0xC0800000),
            (0xC0400000, 0xC0800000, 0xD0, 0xC0800000),
            (0xC0400000, 0xC0800000, 0xF0, 0xC0800000),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for a, b, imm, low in cases:
                    m = run(mod, base(imm), {2: src1_of(a),
                                             3: pack_bits([b, 0xDEADBEEF, 0, 0]),
                                             1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], want(low), (a, b, imm))
                m = run(mod, HIGH, {10: src1_of(0x3F800000), 11: pack_bits([0x40000000, 0, 0, 0])})
                self.assertEqual(m.xmm[9], want(0x40000000))
                # Dest aliasing src1 / src2
                m = run(mod, ALIAS1, {1: src1_of(0xC0400000), 3: pack_bits([0xC0800000, 0, 0, 0])})
                self.assertEqual(m.xmm[1], want(0xC0800000))
                m = run(mod, ALIAS2, {2: src1_of(0xC0400000), 1: pack_bits([0xC0800000, 0, 0, 0])})
                self.assertEqual(m.xmm[1], want(0xC0800000))


if __name__ == "__main__":
    unittest.main()
