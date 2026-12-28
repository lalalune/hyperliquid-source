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


# masked vscalefpd xmm1{k2}, xmm2, xmm3
# (EVEX.128.66.0F38.W1 2C /r, aaa=k2,
# native-verified; dest ModRM reg, src1
# EVEX.vvvv, src2 ModRM r/m, and src1/aaa/z
# packed in cc as src1 | aaa << 12 | z << 15)
def base(z=0):
    return [0x62, 0xF2, 0xED, 0x8A if z else 0x0A, 0x2C, 0xCB]


HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x2C, 0xDC]
HIGHZ = [0x62, 0x52, 0xAD, 0x8F, 0x2C, 0xDC]
ALIAS1 = [0x62, 0xF2, 0xF5, 0x0A, 0x2C, 0xCB]
ALIAS1Z = [0x62, 0xF2, 0xF5, 0x8A, 0x2C, 0xCB]
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0x2C, 0xC9]
ALIAS2Z = [0x62, 0xF2, 0xED, 0x8A, 0x2C, 0xC9]
OLD_LANES = [0x0D15EA5E11111111, 0x2222222233333333]


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack(
            "<Q", struct.pack("<d", value))[0] << (64 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


OLD = pack_bits(OLD_LANES)

# Native vectors with every writemask bit set:
# (src1, src2, result lanes) for floor exponent,
# overflow, denormal underflow ties, denormal
# src1, zero/inf specials, NaN priority/quieting.
CASES = [
    (pack([1.5, -3.0]), pack([2.9, -0.9]),
     [0x4018000000000000, 0xBFF8000000000000]),
    (pack([8.0, 8.0]), pack([-2.1, 2.1]),
     [0x3FF0000000000000, 0x4040000000000000]),
    (pack_bits([0x3FF4000000000000, 0x8000000000000000]),
     pack_bits([0x0000000000000000, 0x8000000000000000]),
     [0x3FF4000000000000, 0x8000000000000000]),
    (pack_bits([0x0000000000000001, 0x7FEFFFFFFFFFFFFF]),
     pack_bits([0x000FFFFFFFFFFFFF, 0x8000000000000001]),
     [0x0000000000000001, 0x7FDFFFFFFFFFFFFF]),
    (pack([1.0, -2.0]), pack([1023.0, 1024.0]),
     [0x7FE0000000000000, 0xFFF0000000000000]),
    (pack([1.0, 1.0]), pack([2000.0, -2000.0]),
     [0x7FF0000000000000, 0x0000000000000000]),
    (pack([1.0, 1.0]), pack([-1022.0, -1074.0]),
     [0x0010000000000000, 0x0000000000000001]),
    (pack([1.0, 3.0]), pack([-1075.0, -1075.0]),
     [0x0000000000000000, 0x0000000000000002]),
    (pack([5.0, 7.0]), pack([-1075.0, -1075.0]),
     [0x0000000000000002, 0x0000000000000004]),
    (pack([1.5, 2.5]), pack([-1075.0, -1075.0]),
     [0x0000000000000001, 0x0000000000000001]),
    (pack_bits([0x0000000000000001, 0x000FFFFFFFFFFFFF]),
     pack([1.0, 1.0]),
     [0x0000000000000002, 0x001FFFFFFFFFFFFE]),
    (pack_bits([0x8000000000000001, 0x0008000000000000]),
     pack([53.0, -1.0]),
     [0x8020000000000000, 0x0004000000000000]),
    (pack_bits([0x7FF0000000000001, 0xFFF8000000000001]),
     pack([2.0, 2.0]),
     [0x7FF8000000000001, 0xFFF8000000000001]),
    (pack_bits([0x7FF8000000000001, 0xFFF8000000000001]),
     pack_bits([0x7FF0000000000000, 0xFFF0000000000000]),
     [0x7FF0000000000000, 0x0000000000000000]),
    (pack_bits([0x7FF0000000000001, 0xFFF0000000000001]),
     pack_bits([0x7FF0000000000000, 0xFFF0000000000000]),
     [0x7FF8000000000001, 0xFFF8000000000001]),
    (pack([1.5, 0.0]),
     pack_bits([0x7FF0000000000002, 0xFFF8000000000002]),
     [0x7FF8000000000002, 0xFFF8000000000002]),
    (pack_bits([0x7FF0000000000000, 0x7FF0000000000001]),
     pack_bits([0x7FF8000000000003, 0x7FF8000000000004]),
     [0x7FF8000000000003, 0x7FF8000000000001]),
    (pack([1.5, 0.0]),
     pack_bits([0x7FF0000000000000] * 2),
     [0x7FF0000000000000, 0xFFF8000000000000]),
    (pack([-1.5, -0.0]),
     pack_bits([0xFFF0000000000000] * 2),
     [0x8000000000000000, 0x8000000000000000]),
    (pack_bits([0x7FF0000000000000, 0xFFF0000000000000]),
     pack_bits([0x7FF0000000000000, 0xFFF0000000000000]),
     [0x7FF0000000000000, 0xFFF8000000000000]),
    (pack_bits([0xFFF0000000000000, 0x7FF0000000000000]),
     pack_bits([0xFFF0000000000000, 0x7FF0000000000000]),
     [0xFFF8000000000000, 0x7FF0000000000000]),
    (pack([0.0, -0.0]), pack([1e308, 1e308]),
     [0x0000000000000000, 0x8000000000000000]),
    (pack_bits([0x7FF0000000000000, 0xFFF0000000000000]),
     pack([-1e308, -1e308]),
     [0x7FF0000000000000, 0xFFF0000000000000]),
    (pack([3.0, 3.0]),
     pack_bits([0x000FFFFFFFFFFFFF, 0x800FFFFFFFFFFFFF]),
     [0x4008000000000000, 0x3FF8000000000000]),
    (pack([3.0, 3.0]),
     pack_bits([0x3FEFFFFFFFFFFFFF, 0xBFEFFFFFFFFFFFFF]),
     [0x4008000000000000, 0x3FF8000000000000]),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc,
                     row.size, row.width),
                    ("vscalefpd", ("x", 1), ("x", 3),
                     2 | (2 << 12), 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc,
                                 2 | (2 << 12) | (1 << 15))
                row = dec(mod, HIGH)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc),
                    ("vscalefpd", ("x", 11), ("x", 12),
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
                # xmm17, EVEX.W=0 (native-valid
                # float32 sibling), pp none/F3/F2,
                # m-mmmm 0F/00/0F3A, opcode 2D
                # (native-valid scalar sibling)/
                # 2E, reserved EVEX bits incl.
                # EVEX.U=0, and a legacy 66 prefix
                # or REX before EVEX
                for raw in (
                        [0x62, 0xF2, 0xED, 0x08, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0x88, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0x1A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0x2A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0x4A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0xAA, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0xCA, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0x6A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0xEA, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0x09, 0x2C, 0x09],
                        [0x62, 0xF2, 0xED, 0x89, 0x2C, 0x49,
                         0x01],
                        [0x62, 0xF2, 0xF5, 0x02, 0x2C, 0xCB],
                        [0x62, 0xE2, 0xED, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xB2, 0xED, 0x0A, 0x2C, 0xC9],
                        [0x62, 0xF2, 0x6D, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xEC, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xEE, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xEF, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF1, 0xED, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF0, 0xED, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF3, 0xED, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF2, 0xED, 0x0A, 0x2D, 0xCB],
                        [0x62, 0xF2, 0xED, 0x0A, 0x2E, 0xCB],
                        [0x62, 0xF2, 0xE9, 0x0A, 0x2C, 0xCB],
                        [0x62, 0xF6, 0xED, 0x0A, 0x2C, 0xCB],
                        [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x2C,
                         0xCB],
                        [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x2C,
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
                                k={2: 3})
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
                # k=01 and k=10, merging keeps
                # the old lane, zeroing zeroes it;
                # writemask bits above lane 1 are
                # ignored at EVEX.128
                src1, src2, want = CASES[0]
                for kval in (1, 2, 0xF1, 0xF2):
                    for z in (0, 1):
                        lanes = [
                            want[lane] if kval >> lane & 1
                            else (0 if z else OLD_LANES[lane])
                            for lane in range(2)]
                        m = run(mod, base(z),
                                {1: OLD, 2: src1, 3: src2},
                                k={2: kval})
                        self.assertEqual(m.xmm[1],
                                         pack_bits(lanes))
                m = run(mod, base(),
                        {1: OLD, 2: src1, 3: src2},
                        k={2: 0xFC})
                self.assertEqual(m.xmm[1], OLD)
                # high registers, mask 01
                m = run(mod, HIGH,
                        {11: OLD, 10: src1, 12: src2},
                        k={7: 1})
                self.assertEqual(m.xmm[11], pack_bits(
                    [want[0], OLD_LANES[1]]))
                m = run(mod, HIGHZ,
                        {11: OLD, 10: src1, 12: src2},
                        k={7: 1})
                self.assertEqual(m.xmm[11], pack_bits(
                    [want[0], 0]))
                # destination aliasing src1, then
                # src2: sources and the old
                # destination are read before the
                # write, so masked-off merging
                # lanes keep that source's lane
                src1_lanes = [(src1 >> (64 * lane))
                              & 0xFFFFFFFFFFFFFFFF
                              for lane in range(2)]
                src2_lanes = [(src2 >> (64 * lane))
                              & 0xFFFFFFFFFFFFFFFF
                              for lane in range(2)]
                m = run(mod, ALIAS1, {1: src1, 3: src2},
                        k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [want[0], src1_lanes[1]]))
                m = run(mod, ALIAS1Z, {1: src1, 3: src2},
                        k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [want[0], 0]))
                m = run(mod, ALIAS2, {2: src1, 1: src2},
                        k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [src2_lanes[0], want[1]]))
                self.assertEqual(m.xmm[2], src1)
                m = run(mod, ALIAS2Z, {2: src1, 1: src2},
                        k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, want[1]]))


if __name__ == "__main__":
    unittest.main()
