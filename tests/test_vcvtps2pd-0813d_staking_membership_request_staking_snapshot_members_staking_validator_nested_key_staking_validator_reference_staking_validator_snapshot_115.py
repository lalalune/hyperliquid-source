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


# vcvtps2pd xmm1, xmm2 unmasked register source
# (EVEX.128.0F.W0 5A /r, native-verified; aaa=0,
# vvvv=1111 reserved; dest is ModRM reg, source
# is ModRM r/m)
CASE = [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xCA]
# vcvtps2pd xmm11, xmm12 unmasked (high)
HIGH = [0x62, 0x51, 0x7C, 0x08, 0x5A, 0xDC]

# Native vectors: source low floats 1.5 and -2.25
# (0x3fc00000, 0xc0100000), upper 64 bits all ones
# (ignored); dest doubles 1.5 and -2.25
# (0x3ff8000000000000, 0xc002000000000000), old
# dest fully overwritten.  Masked native probes
# (aaa != 0, rejected here) showed writemask bit i
# gates dest qword lane i, merging keeps
# unselected lanes and zeroing clears them; the
# memory-source form reads m64, disp8 x8.  Native
# qNaN 0x7fc00001 and sNaN 0x7f800001 both widen
# to 0x7ff8000020000000 (payload carried, sNaN
# quieted); -inf and the minimum subnormal widen
# to 0xfff0000000000000 and 0x36a0000000000000.
SRC = 0xFFFFFFFFFFFFFFFFC01000003FC00000
EXPECT = 0xC0020000000000003FF8000000000000
DEST = 0xE7E6E5E4E3E2E1E0D7D6D5D4D3D2D1D0


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtps2pd", ("x", 1), ("x", 2), None, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtps2pd", ("x", 11), ("x", 12), None))
                # L'L=01/10 (ymm/zmm dest,
                # native-valid) and L'L=11
                # (native #UD), EVEX.b register
                # and memory source (native-
                # valid plain form), memory
                # source unmasked, masked and
                # disp8 (native-valid m64,
                # disp8 scaled by 8), z with
                # aaa=0 (native #UD), writemask
                # aaa=1 merging and z+aaa=1
                # zeroing (native-valid masked),
                # EVEX.V'=0 and EVEX.vvvv !=
                # 1111 (native #UD), EVEX.R'=0
                # (dest xmm17), EVEX.X=0 with
                # mod=3 (source xmm18), EVEX.W=1
                # pp=00 and pp=66 W=0 (native
                # #UD), pp=66/W=1 (vcvtpd2ps),
                # pp=F3 (vcvtss2sd), pp=F2
                # (native #UD), m-mmmm
                # 00/0F38/0F3A (native #UD),
                # opcode 5B (vcvtdq2ps), reserved
                # EVEX bits incl. EVEX.U=0, and
                # a legacy 66 prefix or REX
                # before EVEX
                for raw in ([0x62, 0xF1, 0x7C, 0x28, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x48, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x68, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x5A, 0x09],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0x09],
                            [0x62, 0xF1, 0x7C, 0x09, 0x5A, 0x09],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0x49, 0x01],
                            [0x62, 0xF1, 0x7C, 0x88, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x09, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x89, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x00, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x74, 0x08, 0x5A, 0xCA],
                            [0x62, 0xE1, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xB1, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF0, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF3, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF5, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x78, 0x08, 0x5A, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: DEST, 2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = source register xmm1
                m = run(mod, [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="nan"):
                # qNaN low, sNaN high, upper junk
                m = run(mod, CASE,
                        {1: DEST,
                         2: 0xFFFFFFFFFFFFFFFF7F8000017FC00001})
                self.assertEqual(
                    m.xmm[1],
                    0x7FF80000200000007FF8000020000000)
            with self.subTest(mod=mod.__name__, op="special"):
                # -inf low, minimum subnormal high
                m = run(mod, CASE,
                        {1: DEST,
                         2: 0xFFFFFFFFFFFFFFFF00000001FF800000})
                self.assertEqual(
                    m.xmm[1],
                    0x36A0000000000000FFF0000000000000)


if __name__ == "__main__":
    unittest.main()
