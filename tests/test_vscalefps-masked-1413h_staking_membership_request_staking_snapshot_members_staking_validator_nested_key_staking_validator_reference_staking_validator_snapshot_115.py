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


# masked vscalefps xmm1{k2}, xmm2, xmm3
# (EVEX.128.66.0F38.W0 2C /r, aaa=k2,
# native-verified; dest ModRM reg, src1
# EVEX.vvvv, src2 ModRM r/m, and src1/aaa/z
# packed in cc as src1 | aaa << 12 | z << 15)
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x2C, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x2C, 0xDC]
HIGHZ = [0x62, 0x52, 0x2D, 0x8F, 0x2C, 0xDC]
ALIAS1 = [0x62, 0xF2, 0x75, 0x0A, 0x2C, 0xCB]
ALIAS1Z = [0x62, 0xF2, 0x75, 0x8A, 0x2C, 0xCB]
ALIAS2 = [0x62, 0xF2, 0x6D, 0x0A, 0x2C, 0xC9]
ALIAS2Z = [0x62, 0xF2, 0x6D, 0x8A, 0x2C, 0xC9]
OLD_LANES = [0x0D15EA5E, 0x11111111, 0x22222222, 0x33333333]


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack(
            "<I", struct.pack("<f", value))[0] << (32 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


OLD = pack_bits(OLD_LANES)

# Native vectors with every writemask bit set:
# (src1, src2, result lanes) for floor exponent,
# overflow, denormal underflow ties, denormal
# src1, zero/inf specials, NaN priority/quieting.
CASES = [
    (pack([1.5, 2.0, -3.0, 0.5]),
     pack([2.9, -1.9, 0.9, -0.9]),
     [0x40C00000, 0x3F000000, 0xC0400000, 0x3E800000]),
    (pack([8.0] * 4), pack([-2.1, 2.1, -1.0, 1.9999]),
     [0x3F800000, 0x42000000, 0x40800000, 0x41800000]),
    (pack_bits([0x3FA00000, 0x80000000, 0x00000001,
                0x7F7FFFFF]),
     pack_bits([0x00000000, 0x80000000, 0x007FFFFF,
                0x80000001]),
     [0x3FA00000, 0x80000000, 0x00000001, 0x7EFFFFFF]),
    (pack([1.0, 1.0, 1.0, -2.0]),
     pack([127.0, 128.0, 1000.0, 1000.0]),
     [0x7F000000, 0x7F800000, 0x7F800000, 0xFF800000]),
    (pack([1.0, 1.0, 1.0, 3.0]),
     pack([-126.0, -127.0, -149.0, -150.0]),
     [0x00800000, 0x00400000, 0x00000001, 0x00000002]),
    (pack([1.5, 2.5, 1.0, 5.0]),
     pack([-149.0, -149.0, -150.0, -150.0]),
     [0x00000002, 0x00000002, 0x00000000, 0x00000002]),
    (pack_bits([0x00000001, 0x007FFFFF, 0x80000001,
                0x00400000]),
     pack([1.0, 1.0, 23.0, -1.0]),
     [0x00000002, 0x00FFFFFE, 0x80800000, 0x00200000]),
    (pack_bits([0x7F800001, 0xFFC00001, 0x7F800000,
                0xFF800000]),
     pack([2.0, 2.0, -1000.0, 1000.0]),
     [0x7FC00001, 0xFFC00001, 0x7F800000, 0xFF800000]),
    (pack_bits([0x3FC00000, 0x00000000, 0x7F800000,
                0x7F800001]),
     pack_bits([0x7F800001, 0xFFC00002, 0x7FC00003,
                0x7FC00004]),
     [0x7FC00001, 0xFFC00002, 0x7FC00003, 0x7FC00001]),
    (pack([1.5, -1.5, 0.0, -0.0]),
     pack_bits([0x7F800000] * 4),
     [0x7F800000, 0xFF800000, 0xFFC00000, 0xFFC00000]),
    (pack([1.5, -1.5, 0.0, -0.0]),
     pack_bits([0xFF800000] * 4),
     [0x00000000, 0x80000000, 0x00000000, 0x80000000]),
    (pack_bits([0x7F800000, 0xFF800000, 0x7F800000,
                0xFF800000]),
     pack_bits([0x7F800000, 0x7F800000, 0xFF800000,
                0xFF800000]),
     [0x7F800000, 0xFF800000, 0xFFC00000, 0xFFC00000]),
    (pack([0.0, -0.0, 0.0, -0.0]),
     pack([1e30, 1e30, -1e30, -1e30]),
     [0x00000000, 0x80000000, 0x00000000, 0x80000000]),
    (pack([3.0] * 4),
     pack_bits([0x007FFFFF, 0x807FFFFF,
                struct.unpack(
                    "<I", struct.pack("<f", 0.999999))[0],
                struct.unpack(
                    "<I", struct.pack("<f", -0.999999))[0]]),
     [0x40400000, 0x3FC00000, 0x40400000, 0x3FC00000]),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc,
                     row.size, row.width),
                    ("vscalefps", ("x", 1), ("x", 3),
                     2 | (2 << 12), 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc,
                                 2 | (2 << 12) | (1 << 15))
                row = dec(mod, HIGH)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc),
                    ("vscalefps", ("x", 11), ("x", 12),
                     10 | (7 << 12)))
                row = dec(mod, HIGHZ)
                self.assertEqual(row.cc,
                                 10 | (7 << 12) | (1 << 15))
                row = dec(mod, ALIAS1)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("x", 3),
                                  1 | (2 << 12)))
                # unmasked (native-valid), z with
                # aaa=0 (native #UD), EVEX.b SAE
                # masked (native-valid), L'L=01/10
                # masked ymm/zmm (native-valid
                # wider variants), L'L=11 merging
                # and zeroing (native #UD), memory
                # src2 masked and zeroing
                # (native-valid, disp8 scaled by
                # 16), EVEX.V'=0 (src1 xmm17),
                # EVEX.R'=0 (dest xmm17), src2
                # xmm17, EVEX.W=1 (native-valid
                # float64 sibling), pp none/F3/F2,
                # m-mmmm 0F/00/0F3A, opcode 2D
                # (native-valid scalar sibling)/
                # 2E, reserved EVEX bits incl.
                # EVEX.U=0, and a legacy 66 prefix
                # or REX before EVEX
                for raw in (
                        [0x62, 0xF2, 0x6D, 0x08, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0x88, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0x1A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0x2A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0x4A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0xAA, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0xCA, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0x6A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0xEA, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0x09, 0x2C, 0x09],
                        [0x62, 0xF2, 0x6D, 0x89, 0x2C, 0x49,
                         0x01],
                        [0x62, 0xF2, 0x75, 0x02, 0x2C, 0xCB],
                        [0x62, 0xE2, 0x6D, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xB2, 0x6D, 0x0A, 0x2C, 0xC9],
                        [0x62, 0xF2, 0xED, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6C, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6E, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6F, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF1, 0x6D, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF0, 0x6D, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF3, 0x6D, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0x6D, 0x0A, 0x2D, 0xCB],
                        [0x62, 0xF2, 0x6D, 0x0A, 0x2E, 0xCB],
                        [0x62, 0xF2, 0x69, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF6, 0x6D, 0x0A, 0x2C, 0xCB],
                        [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x2C,
                         0xCB],
                        [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x2C,
                         0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src1, src2, want in CASES:
                    for z in (0, 1):
                        m = run(mod, base(z),
                                {1: OLD, 2: src1, 3: src2},
                                k={2: 0xF})
                        self.assertEqual(m.xmm[1],
                                         pack_bits(want))
                        # every lane masked off:
                        # merging keeps the old
                        # destination, zeroing
                        # zeroes it (native)
                        m = run(mod, base(z),
                                {1: OLD, 2: src1, 3: src2},
                                k={2: 0})
                        self.assertEqual(
                            m.xmm[1], OLD if not z else 0)
                # per-element writemask (native):
                # k=0101 and k=1010, merging keeps
                # the old lane, zeroing zeroes it;
                # writemask bits above lane 3 are
                # ignored at EVEX.128
                src1, src2, want = CASES[0]
                for kval in (5, 10, 0xF5, 0xFA):
                    for z in (0, 1):
                        lanes = [
                            want[lane] if kval >> lane & 1
                            else (0 if z else OLD_LANES[lane])
                            for lane in range(4)]
                        m = run(mod, base(z),
                                {1: OLD, 2: src1, 3: src2},
                                k={2: kval})
                        self.assertEqual(m.xmm[1],
                                         pack_bits(lanes))
                m = run(mod, base(),
                        {1: OLD, 2: src1, 3: src2},
                        k={2: 0xF0})
                self.assertEqual(m.xmm[1], OLD)
                # high registers, mask 0101
                m = run(mod, HIGH,
                        {11: OLD, 10: src1, 12: src2},
                        k={7: 5})
                self.assertEqual(m.xmm[11], pack_bits(
                    [want[0], OLD_LANES[1], want[2],
                     OLD_LANES[3]]))
                m = run(mod, HIGHZ,
                        {11: OLD, 10: src1, 12: src2},
                        k={7: 5})
                self.assertEqual(m.xmm[11], pack_bits(
                    [want[0], 0, want[2], 0]))
                # destination aliasing src1, then
                # src2: sources and the old
                # destination are read before the
                # write, so masked-off merging
                # lanes keep that source's lane
                src1_lanes = [(src1 >> (32 * lane))
                              & 0xFFFFFFFF
                              for lane in range(4)]
                src2_lanes = [(src2 >> (32 * lane))
                              & 0xFFFFFFFF
                              for lane in range(4)]
                m = run(mod, ALIAS1, {1: src1, 3: src2},
                        k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [want[0], src1_lanes[1], want[2],
                     src1_lanes[3]]))
                m = run(mod, ALIAS1Z, {1: src1, 3: src2},
                        k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [want[0], 0, want[2], 0]))
                m = run(mod, ALIAS2, {2: src1, 1: src2},
                        k={2: 10})
                self.assertEqual(m.xmm[1], pack_bits(
                    [src2_lanes[0], want[1],
                     src2_lanes[2], want[3]]))
                self.assertEqual(m.xmm[2], src1)
                m = run(mod, ALIAS2Z, {2: src1, 1: src2},
                        k={2: 10})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, want[1], 0, want[3]]))


if __name__ == "__main__":
    unittest.main()
