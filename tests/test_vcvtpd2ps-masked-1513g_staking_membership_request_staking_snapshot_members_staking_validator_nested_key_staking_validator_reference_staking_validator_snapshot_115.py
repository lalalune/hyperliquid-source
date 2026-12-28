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
    machine.k = [0] * 8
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


# vcvtpd2ps xmm1{k2}, xmm2 masked merging and
# vcvtpd2ps xmm1{k2}{z}, xmm2 zeroing register
# source (EVEX.128.66.0F.W1 5A /r, aaa=k2,
# vvvv=1111 reserved; dest is ModRM reg, source
# is ModRM r/m, aaa/z packed in cc as
# aaa << 12 | z << 15; native-verified)
CASE = [0x62, 0xF1, 0xFD, 0x0A, 0x5A, 0xCA]
ZEROING = [0x62, 0xF1, 0xFD, 0x8A, 0x5A, 0xCA]
# vcvtpd2ps xmm11{k7}, xmm12 masked (high)
HIGH = [0x62, 0x51, 0xFD, 0x0F, 0x5A, 0xDC]
HIGHZ = [0x62, 0x51, 0xFD, 0x8F, 0x5A, 0xDC]

# Native vectors: source doubles 1.5 and -2.25
# convert to singles 0x3fc00000 and 0xc0100000 in
# the low qword; the upper qword of dest is
# zeroed in both merging and zeroing forms, even
# with no mask bit set, and writemask bits above
# lane 1 are ignored.  Old dest low single lanes
# are 0xd3d2d1d0 and 0xd7d6d5d4.
SRC = 0xC0020000000000003FF8000000000000
DEST = 0xe7e6e5e4e3e2e1e0d7d6d5d4d3d2d1d0
RESULT = 0x0000000000000000C01000003FC00000
MERGING = {0: 0xD7D6D5D4D3D2D1D0, 1: 0xD7D6D5D43FC00000,
           2: 0xC0100000D3D2D1D0, 3: RESULT,
           4: 0xD7D6D5D4D3D2D1D0, 5: 0xD7D6D5D43FC00000,
           6: 0xC0100000D3D2D1D0, 7: RESULT}
ZEROED = {0: 0, 1: 0x000000003FC00000,
          2: 0xC010000000000000, 3: RESULT,
          4: 0, 5: 0x000000003FC00000,
          6: 0xC010000000000000, 7: RESULT}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtpd2ps", ("x", 1), ("x", 2),
                                  2 << 12, 6, 16))
                row = dec(mod, ZEROING)
                self.assertEqual(row.cc, (2 << 12) | (1 << 15))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtpd2ps", ("x", 11), ("x", 12),
                                  7 << 12))
                row = dec(mod, HIGHZ)
                self.assertEqual(row.cc, (7 << 12) | (1 << 15))
                # unmasked aaa=0 (native-valid)
                # and z with aaa=0 (native #UD),
                # L'L=01/10 (ymm/zmm source,
                # native-valid) and L'L=11
                # merging and zeroing (native
                # #UD), EVEX.b register
                # ({rn-sae}) and memory (1to2
                # broadcast) forms, memory
                # source plain and zeroing
                # disp8 (native-valid, disp8
                # scaled by 16), EVEX.V'=0 and
                # EVEX.vvvv != 1111 (native
                # #UD), EVEX.R'=0 (dest xmm17),
                # EVEX.X=0 with mod=3 (source
                # xmm18), EVEX.W=0 with pp=66
                # (native #UD), pp none/F3
                # (native #UD) and pp F2 (scalar
                # form, native-valid), m-mmmm
                # 0F38/00/0F3A (native #UD),
                # opcode 5B (native #UD),
                # reserved EVEX bits incl.
                # EVEX.U=0, and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0xFD, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x88, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x2A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x4A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x6A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0xEA, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x1A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x1A, 0x5A, 0x09],
                            [0x62, 0xF1, 0xFD, 0x09, 0x5A, 0x09],
                            [0x62, 0xF1, 0xFD, 0x89, 0x5A, 0x49, 0x01],
                            [0x62, 0xF1, 0xFD, 0x02, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xED, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xE1, 0xFD, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xB1, 0xFD, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x5B, 0xCA],
                            [0x62, 0xF5, 0xFD, 0x0A, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xF9, 0x0A, 0x5A, 0xCA],
                            [0x66, 0x62, 0xF1, 0xFD, 0x0A, 0x5A, 0xCA],
                            [0x48, 0x62, 0xF1, 0xFD, 0x0A, 0x5A, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # every writemask value 0-7,
                # merging and zeroing (bits
                # above lane 1 ignored, upper
                # qword zeroed either way)
                for mask in range(8):
                    m = run(mod, CASE, {1: DEST, 2: SRC},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], MERGING[mask])
                    self.assertEqual(m.xmm[2], SRC)
                    m = run(mod, ZEROING, {1: DEST, 2: SRC},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], ZEROED[mask])
                m = run(mod, CASE, {1: DEST, 2: SRC}, k={2: 3})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], RESULT)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC}, k={7: 1})
                self.assertEqual(m.xmm[11], MERGING[1])
                m = run(mod, HIGHZ, {11: DEST, 12: SRC}, k={7: 2})
                self.assertEqual(m.xmm[11], ZEROED[2])
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest aliases source, mask
                # partly on: merging lane 1 is
                # the old dest single lane
                # (high half of the 1.5 double)
                m = run(mod, [0x62, 0xF1, 0xFD, 0x09, 0x5A, 0xC9],
                        {1: SRC}, k={1: 1})
                self.assertEqual(m.xmm[1], 0x3FF800003FC00000)
                m = run(mod, [0x62, 0xF1, 0xFD, 0x89, 0x5A, 0xC9],
                        {1: SRC}, k={1: 2})
                self.assertEqual(m.xmm[1], 0xC010000000000000)
            with self.subTest(mod=mod.__name__, op="vectors"):
                # Native vectors (low double, high
                # double -> low single, high single,
                # upper qword zero), mask bits both
                # set: overflow to signed infinity,
                # +inf and -0, quiet NaN payload
                # truncated and signalling NaN
                # quieted, -qNaN and tiny rounding
                # to zero, RN-even ties, subnormal
                # single and max finite single, just
                # above max finite rounding to inf.
                for lo, hi, want in (
                        (0x7E37E43C8800759C, 0xFE37E43C8800759C,
                         0xFF8000007F800000),
                        (0x7FF0000000000000, 0x8000000000000000,
                         0x800000007F800000),
                        (0x7FFC000000000000, 0x7FF0000000000001,
                         0x7FC000007FE00000),
                        (0xFFF8000000000000, 0x00000000000007E8,
                         0x00000000FFC00000),
                        (0x3FF0000010000000, 0x3FF0000030000000,
                         0x3F8000023F800000),
                        (0x37A0000000000000, 0x47EFFFFFE0000000,
                         0x7F7FFFFF00010000),
                        (0x47EFFFFFF0000000, 0x3FF0000000000000,
                         0x3F8000007F800000)):
                    m = run(mod, CASE, {1: DEST, 2: (hi << 64) | lo},
                            k={2: 3})
                    self.assertEqual(m.xmm[1], want)


if __name__ == "__main__":
    unittest.main()
