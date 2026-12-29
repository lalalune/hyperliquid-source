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


# vcvttss2usi eax, xmm2 unmasked register source
# (EVEX.LIG.F3.0F.W0 78 /r, native-verified;
# aaa=0, vvvv=1111 reserved; dest GPR is ModRM
# reg, source xmm is ModRM r/m)
CASE = [0x62, 0xF1, 0x7E, 0x08, 0x78, 0xC2]
# vcvttss2usi rax, xmm2 (W=1, r64 dest)
CASE64 = [0x62, 0xF1, 0xFE, 0x08, 0x78, 0xC2]
# vcvttss2usi r11d, xmm12 unmasked (high)
HIGH = [0x62, 0x51, 0x7E, 0x08, 0x78, 0xDC]

# Native vectors: source single 3.9 truncates to
# 3; W=0 zero-extends over a preset all-ones
# dest.  Invalid sources (NaN, infinity, at or
# above 2**32 for W=0 or 2**64 for W=1, at or
# below -1) give the all-ones indefinite result,
# while -0.9 truncates to a valid 0.  The memory
# form (rejected here) reads m32 at disp8 scaled
# by 4.
SRC = 0x4079999A
DEST = 0xFFFFFFFFFFFFFFFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvttss2usi", ("r", 0), ("x", 2), None, 6, 4))
                row = dec(mod, CASE64)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvttss2usi", ("r", 0), ("x", 2), None, 6, 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.width),
                                 ("vcvttss2usi", ("r", 11), ("x", 12), None, 4))
                # writemask aaa=1 and z with or
                # without aaa (native #UD), L'L=01/10
                # (native-valid, L'L ignored) and
                # L'L=11 (native #UD), EVEX.b register
                # ({sae}, native-valid) and memory
                # (native #UD) forms, memory source
                # plain and disp8 (native-valid,
                # disp8 scaled by 4), EVEX.V'=0 and
                # EVEX.vvvv != 1111 (native #UD),
                # EVEX.R'=0 (dest r17, native #UD),
                # EVEX.X=0 with mod=3 (source xmm18,
                # native-valid), pp 66/F2/none
                # (packed/scalar-double forms,
                # native-valid), m-mmmm 0F38/00/0F3A
                # (native #UD), opcode 79 (rounding
                # form, native-valid), reserved EVEX
                # bits incl. EVEX.U=0, and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x7E, 0x09, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7E, 0x88, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7E, 0x89, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7E, 0x28, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7E, 0x48, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7E, 0x68, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7E, 0x18, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7E, 0x18, 0x78, 0x01],
                            [0x62, 0xF1, 0x7E, 0x08, 0x78, 0x01],
                            [0x62, 0xF1, 0x7E, 0x08, 0x78, 0x41, 0x01],
                            [0x62, 0xF1, 0x7E, 0x00, 0x78, 0xC2],
                            [0x62, 0xF1, 0x6E, 0x08, 0x78, 0xC2],
                            [0x62, 0xE1, 0x7E, 0x08, 0x78, 0xCA],
                            [0x62, 0xB1, 0x7E, 0x08, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7D, 0x08, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7F, 0x08, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7C, 0x08, 0x78, 0xC2],
                            [0x62, 0xF2, 0x7E, 0x08, 0x78, 0xC2],
                            [0x62, 0xF0, 0x7E, 0x08, 0x78, 0xC2],
                            [0x62, 0xF3, 0x7E, 0x08, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7E, 0x08, 0x79, 0xC2],
                            [0x62, 0xF5, 0x7E, 0x08, 0x78, 0xC2],
                            [0x62, 0xF9, 0x7E, 0x08, 0x78, 0xC2],
                            [0x62, 0xF1, 0x7A, 0x08, 0x78, 0xC2],
                            [0x66, 0x62, 0xF1, 0x7E, 0x08, 0x78, 0xC2],
                            [0x48, 0x62, 0xF1, 0x7E, 0x08, 0x78, 0xC2]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Upper source bits ignored, W=0
                # zero-extends over all-ones dest,
                # source unchanged.
                m = run(mod, CASE, {2: (0xDEADBEEF << 32) | SRC},
                        regs={0: DEST})
                self.assertEqual(m.regs[0], 3)
                self.assertEqual(m.xmm[2], (0xDEADBEEF << 32) | SRC)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.regs[0], 3)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {12: SRC}, regs={11: DEST})
                self.assertEqual(m.regs[11], 3)
            with self.subTest(mod=mod.__name__, op="vectors32"):
                # Native W=0 vectors: truncation,
                # -0.9 to valid 0, -1.0 and below to
                # all-ones indefinite, signed zero,
                # max valid single below 2**32, 2**32
                # and above indefinite, 2**31 valid,
                # infinity and NaN (quiet, signalling,
                # negative) indefinite, subnormal to
                # 0.
                for src, want in (
                        (0x4079999A, 3),
                        (0xBF666666, 0),
                        (0xBF800000, 0xFFFFFFFF),
                        (0xBF8CCCCD, 0xFFFFFFFF),
                        (0x00000000, 0),
                        (0x80000000, 0),
                        (0x4E6E6B28, 1000000000),
                        (0x4F7FFFFF, 0xFFFFFF00),
                        (0x4F800000, 0xFFFFFFFF),
                        (0x4F000000, 0x80000000),
                        (0x7F800000, 0xFFFFFFFF),
                        (0xFF800000, 0xFFFFFFFF),
                        (0x7FC00000, 0xFFFFFFFF),
                        (0x7F800001, 0xFFFFFFFF),
                        (0xFFC00000, 0xFFFFFFFF),
                        (0x00000001, 0),
                        (0x47F12060, 123456),
                        (0xC2F70000, 0xFFFFFFFF)):
                    m = run(mod, CASE, {2: src}, regs={0: DEST})
                    self.assertEqual(m.regs[0], want)
            with self.subTest(mod=mod.__name__, op="vectors64"):
                # Native W=1 vectors: 2**32 and 2**63
                # valid, max valid single below
                # 2**64, 2**64 indefinite all-ones,
                # -1.0 indefinite, NaN/infinity
                # indefinite.
                for src, want in (
                        (0x4079999A, 3),
                        (0xBF666666, 0),
                        (0xBF800000, 0xFFFFFFFFFFFFFFFF),
                        (0x4F800000, 0x100000000),
                        (0x5F000000, 0x8000000000000000),
                        (0x5F7FFFFF, 0xFFFFFF0000000000),
                        (0x5F800000, 0xFFFFFFFFFFFFFFFF),
                        (0x7F800000, 0xFFFFFFFFFFFFFFFF),
                        (0x7FC00000, 0xFFFFFFFFFFFFFFFF)):
                    m = run(mod, CASE64, {2: src}, regs={0: DEST})
                    self.assertEqual(m.regs[0], want)


if __name__ == "__main__":
    unittest.main()
