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


# vcvtps2ph xmm1, xmm2, 0 (EVEX.128.66.0F3A.W0
# 1D /r ib, native-verified; destination is
# ModRM r/m, source is ModRM reg, EVEX.vvvv
# reserved 1111, imm8 carried in cc)
CASE = [0x62, 0xF3, 0x7D, 0x08, 0x1D, 0xD1, 0x00]
# vcvtps2ph xmm11, xmm12, 7 (high registers)
HIGH = [0x62, 0x53, 0x7D, 0x08, 0x1D, 0xE3, 0x07]

# Native vectors (imm8, source float bits,
# low-64 half result; destination upper 64
# bits zeroed): rounding of 1.00048828125 /
# -1.00048828125 / 1.0007 / -1.0007 under
# imm8 0 nearest-even, 1 floor, 2 ceil, 3
# truncate (imm8 4-7 use MXCSR, modelled
# nearest-even, so they match imm8 0);
# overflow 65504/65519/65520/70000 and
# -65504/-65520/-70000/1e30 per mode;
# NaN payloads qNaN/sNaN/0x7FA00000/
# 0xFFC12345 -> 0x7E00/0x7E00/0x7F00/0xFE09;
# +inf/-inf/+0/-0 exact; tiny 2**-24/
# 2**-25/1e-8/-1e-8 and single-subnormal
# bits per mode.  Flags preserved natively;
# masked merging kept old destination half
# lanes and zeroing cleared them (rejected
# at decode).
DEST = 0xE7E6E5E4E3E2E1E0D7D6D5D4D3D2D1D0
VECTORS = (
    (0, 0xBF8016F03F8016F0BF8010003F801000,
     0xBC013C01BC003C00),
    (1, 0xBF8016F03F8016F0BF8010003F801000,
     0xBC013C00BC013C00),
    (2, 0xBF8016F03F8016F0BF8010003F801000,
     0xBC003C01BC003C01),
    (3, 0xBF8016F03F8016F0BF8010003F801000,
     0xBC003C00BC003C00),
    (4, 0xBF8016F03F8016F0BF8010003F801000,
     0xBC013C01BC003C00),
    (7, 0xBF8016F03F8016F0BF8010003F801000,
     0xBC013C01BC003C00),
    (0, 0x4788B800477FF000477FEF00477FE000,
     0x7C007C007BFF7BFF),
    (1, 0x4788B800477FF000477FEF00477FE000,
     0x7BFF7BFF7BFF7BFF),
    (2, 0x4788B800477FF000477FEF00477FE000,
     0x7C007C007C007BFF),
    (3, 0x4788B800477FF000477FEF00477FE000,
     0x7BFF7BFF7BFF7BFF),
    (0, 0x7149F2CAC788B800C77FF000C77FE000,
     0x7C00FC00FC00FBFF),
    (1, 0x7149F2CAC788B800C77FF000C77FE000,
     0x7BFFFC00FC00FBFF),
    (2, 0x7149F2CAC788B800C77FF000C77FE000,
     0x7C00FBFFFBFFFBFF),
    (3, 0x7149F2CAC788B800C77FF000C77FE000,
     0x7BFFFBFFFBFFFBFF),
    (0, 0xFFC123457FA000007F8000017FC00000,
     0xFE097F007E007E00),
    (3, 0xFFC123457FA000007F8000017FC00000,
     0xFE097F007E007E00),
    (0, 0x8000000000000000FF8000007F800000,
     0x80000000FC007C00),
    (0, 0xB22BCC77322BCC773300000033800000,
     0x8000000000000001),
    (1, 0xB22BCC77322BCC773300000033800000,
     0x8001000000000001),
    (2, 0xB22BCC77322BCC773300000033800000,
     0x8000000100010001),
    (3, 0xB22BCC77322BCC773300000033800000,
     0x8000000000000001),
    (0, 0xB3800000338000008000000100000001,
     0x8001000180000000),
    (1, 0xB3800000338000008000000100000001,
     0x8001000180010000),
    (2, 0xB3800000338000008000000100000001,
     0x8001000180000001),
    (3, 0xB3800000338000008000000100000001,
     0x8001000180000000),
    (0, 0x4080000040400000400000003F800000,
     0x4400420040003C00),
)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b,
                                  row.size, row.width,
                                  row.cc),
                                 ("vcvtps2ph", ("x", 1),
                                  ("x", 2), 7, 16, 0))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b,
                                  row.cc),
                                 ("vcvtps2ph", ("x", 11),
                                  ("x", 12), 7))
                # imm8 bits above bit 2 are
                # ignored natively
                row = dec(mod, CASE[:-1] + [0xFF])
                self.assertEqual(row.cc, 0xFF)
                # L'L=01/10 ymm/zmm source and
                # L'L=11 (native #UD), EVEX.b,
                # z with aaa=0 (native #UD),
                # aaa=1 merging and z+aaa=1
                # zeroing, EVEX.V'=0 and
                # EVEX.vvvv != 1111 (native
                # #UD), EVEX.W=1 (native #UD),
                # pp 00/F3/F2 (native #UD),
                # m-mmmm 0F38/00/0F (native
                # #UD), opcode 1C (native #UD)
                # and 1E, reserved EVEX bits
                # incl. EVEX.U=0, EVEX.R'=0
                # (source xmm18), EVEX.X=0
                # (destination xmm17), memory
                # destination [rcx] and
                # [rcx+8] disp8=1 scaled by 8,
                # and a legacy 66 prefix or
                # REX before EVEX
                for raw in ([0x62, 0xF3, 0x7D, 0x28, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x48, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x68, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x18, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x88, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x09, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x89, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x00, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x75, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0xFD, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7C, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7E, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7F, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF2, 0x7D, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF0, 0x7D, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF1, 0x7D, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x08, 0x1C, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x08, 0x1E, 0xD1, 0x00],
                            [0x62, 0xF7, 0x7D, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x79, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xE3, 0x7D, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xB3, 0x7D, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x08, 0x1D, 0x11, 0x00],
                            [0x62, 0xF3, 0x7D, 0x08, 0x1D, 0x51, 0x01, 0x00],
                            [0x66, 0x62, 0xF3, 0x7D, 0x08, 0x1D, 0xD1, 0x00],
                            [0x48, 0x62, 0xF3, 0x7D, 0x08, 0x1D, 0xD1, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, src, want in VECTORS:
                    m = run(mod, CASE[:-1] + [imm],
                            {1: DEST, 2: src})
                    self.assertEqual(m.xmm[1], want)
                    self.assertEqual(m.xmm[2], src)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
            with self.subTest(mod=mod.__name__, op="high"):
                imm, src, want = VECTORS[-1]
                m = run(mod, HIGH, {11: DEST, 12: src})
                self.assertEqual(m.xmm[11], want)
            with self.subTest(mod=mod.__name__, op="alias"):
                # destination = source xmm1
                imm, src, want = VECTORS[-1]
                m = run(mod, [0x62, 0xF3, 0x7D, 0x08,
                              0x1D, 0xC9, 0x00],
                        {1: src})
                self.assertEqual(m.xmm[1], want)


if __name__ == "__main__":
    unittest.main()
