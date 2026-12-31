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


# vcvttps2dq xmm1, xmm2 unmasked register source
# (EVEX.128.F3.0F.W0 5B /r, native-verified;
# aaa=0, vvvv=1111 reserved; dest xmm is ModRM
# reg, source xmm is ModRM r/m)
CASE = [0x62, 0xF1, 0x7E, 0x08, 0x5B, 0xCA]
# vcvttps2dq xmm11, xmm12 unmasked (high)
HIGH = [0x62, 0x51, 0x7E, 0x08, 0x5B, 0xDC]
# vcvttps2dq xmm2, xmm2 (dest aliases source)
ALIAS = [0x62, 0xF1, 0x7E, 0x08, 0x5B, 0xD2]


def pack(lanes):
    value = 0
    for index, lane in enumerate(lanes):
        value |= lane << (32 * index)
    return value


# Native vectors: lanes [3.9, -3.9, -0.9, max
# single below 2**31] truncate to [3, -3, 0,
# 0x7fffff80].  NaN, infinity, a value at or
# above 2**31 or below -2**31 gives the signed
# indefinite 0x80000000; -2**31 itself gives
# 0x80000000 as the valid minimum.  The memory
# form (rejected here) reads m128 at disp8
# scaled by 16.
SRC = pack((0x4079999A, 0xC079999A, 0xBF666666, 0x4EFFFFFF))
WANT = pack((0x00000003, 0xFFFFFFFD, 0x00000000, 0x7FFFFF80))
DEST = pack((0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvttps2dq", ("x", 1), ("x", 2), None, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.width),
                                 ("vcvttps2dq", ("x", 11), ("x", 12), None, 16))
                # writemask aaa=1 merging and z+aaa
                # zeroing (native-valid), z with
                # aaa=0 (native #UD), L'L=01/10
                # (native-valid ymm/zmm) and L'L=11
                # (native #UD), EVEX.b register and
                # memory broadcast forms
                # (native-valid), memory source plain
                # and disp8 (native-valid, disp8
                # scaled by 16), EVEX.V'=0 and
                # EVEX.vvvv != 1111 (native #UD),
                # EVEX.W=1 (native #UD), EVEX.R'=0
                # (dest xmm17, native-valid),
                # EVEX.X=0 with mod=3 (source xmm18,
                # native-valid), pp 66/none
                # (rounding/dq2ps forms, native-
                # valid) and pp F2 (native #UD),
                # m-mmmm 0F38/00/0F3A (native #UD),
                # opcodes 5A/5C (native-valid other
                # instructions), reserved EVEX bits
                # incl. EVEX.U=0, and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x7E, 0x09, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x89, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x88, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x28, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x48, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x68, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x18, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x18, 0x5B, 0x09],
                            [0x62, 0xF1, 0x7E, 0x08, 0x5B, 0x09],
                            [0x62, 0xF1, 0x7E, 0x08, 0x5B, 0x49, 0x01],
                            [0x62, 0xF1, 0x7E, 0x00, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x6E, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x08, 0x5B, 0xCA],
                            [0x62, 0xE1, 0x7E, 0x08, 0x5B, 0xCA],
                            [0x62, 0xB1, 0x7E, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF0, 0x7E, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x5C, 0xCA],
                            [0x62, 0xF1, 0x7A, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF5, 0x7E, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF9, 0x7E, 0x08, 0x5B, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7E, 0x08, 0x5B, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7E, 0x08, 0x5B, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # All dest lanes written over the
                # preset pattern, source unchanged.
                m = run(mod, CASE, {2: SRC, 1: DEST})
                self.assertEqual(m.xmm[1], WANT)
                self.assertEqual(m.xmm[2], SRC)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], WANT)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {12: SRC, 11: DEST})
                self.assertEqual(m.xmm[11], WANT)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, ALIAS, {2: SRC})
                self.assertEqual(m.xmm[2], WANT)
            with self.subTest(mod=mod.__name__, op="vectors"):
                # Native lane vectors: bounds (2**31
                # indefinite, -2**31 valid minimum,
                # below -2**31 indefinite, 1e9),
                # infinity and NaN (quiet,
                # signalling, negative) indefinite,
                # subnormal and signed zero to 0,
                # -1.9 to -1, fractions truncating,
                # halves truncating toward zero and
                # the negative max-valid magnitude.
                for src, want in (
                        ((0x4F000000, 0xCF000000, 0xCF000001, 0x4E6E6B28),
                         (0x80000000, 0x80000000, 0x80000000, 0x3B9ACA00)),
                        ((0x7F800000, 0xFF800000, 0x7FC00000, 0x7F800001),
                         (0x80000000, 0x80000000, 0x80000000, 0x80000000)),
                        ((0xFFC00000, 0x00000001, 0x80000001, 0xBFF33333),
                         (0x80000000, 0x00000000, 0x00000000, 0xFFFFFFFF)),
                        ((0x00000000, 0x80000000, 0x47F12060, 0xC2F70000),
                         (0x00000000, 0x00000000, 0x0001E240, 0xFFFFFF85)),
                        ((0x40200000, 0xC0200000, 0x4B800000, 0xCEFFFFFF),
                         (0x00000002, 0xFFFFFFFE, 0x01000000, 0x80000080))):
                    m = run(mod, CASE, {2: pack(src), 1: DEST})
                    self.assertEqual(m.xmm[1], pack(want))


if __name__ == "__main__":
    unittest.main()
