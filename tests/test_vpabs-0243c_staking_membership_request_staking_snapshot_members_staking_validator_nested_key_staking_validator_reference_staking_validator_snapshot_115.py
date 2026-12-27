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


# EVEX vpabsb/vpabsw/vpabsd xmm1, xmm2 (objdump-verified)
CASE_B = [0x62, 0xF2, 0x7D, 0x08, 0x1C, 0xCA]
CASE_W = [0x62, 0xF2, 0x7D, 0x08, 0x1D, 0xCA]
CASE_D = [0x62, 0xF2, 0x7D, 0x08, 0x1E, 0xCA]
# EVEX.W=1 is ignored natively for vpabsb
CASE_B_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x1C, 0xCA]
# vpabsb xmm11, xmm12 (high registers)
HIGH_B = [0x62, 0x52, 0x7D, 0x08, 0x1C, 0xDC]
# vpabsw xmm11, [rcx+16] (disp8=1 scaled by 16)
MEM_W16 = [0x62, 0x72, 0x7D, 0x08, 0x1D, 0x59, 0x01]
# vpabsd xmm1, [rcx-16]
MEM_D16 = [0x62, 0xF2, 0x7D, 0x08, 0x1E, 0x49, 0xFF]
# vpabsb xmm1, [rcx+r8] (EVEX.X SIB index extension)
SIB_B = [0x62, 0xB2, 0x7D, 0x08, 0x1C, 0x0C, 0x01]

# Native vectors (AVX512BW/VL execution), packed LE.
# Each width includes INT_MIN (maps to itself), -1, 0
# and INT_MAX lanes.
SRC_B = int.from_bytes(bytes([0x80, 0xFF, 0x00, 0x7F, 0x81, 0x01, 0xFE, 0x02,
                              0x80, 0x40, 0xC0, 0x10, 0xF0, 0x0F, 0x99, 0x67]), "little")
EXP_B = int.from_bytes(bytes([0x80, 0x01, 0x00, 0x7F, 0x7F, 0x01, 0x02, 0x02,
                              0x80, 0x40, 0x40, 0x10, 0x10, 0x0F, 0x67, 0x67]), "little")
SRC_W = int.from_bytes(struct.pack("<8H", 0x8000, 0xFFFF, 0x0000, 0x7FFF,
                                   0x8001, 0x0001, 0xFFFE, 0x1234), "little")
EXP_W = int.from_bytes(struct.pack("<8H", 0x8000, 0x0001, 0x0000, 0x7FFF,
                                   0x7FFF, 0x0001, 0x0002, 0x1234), "little")
SRC_D = int.from_bytes(struct.pack("<4I", 0x80000000, 0xFFFFFFFF, 0x00000000,
                                   0x7FFFFFFF), "little")
EXP_D = int.from_bytes(struct.pack("<4I", 0x80000000, 0x00000001, 0x00000000,
                                   0x7FFFFFFF), "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, op in ((CASE_B, "vpabsb"), (CASE_W, "vpabsw"),
                                (CASE_D, "vpabsd"), (CASE_B_W1, "vpabsb")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                     (op, ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH_B)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpabsb", ("x", 11), ("x", 12)))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vpabsw", ("x", 11),
                                  ("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.op, row.b),
                                 ("vpabsd", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_B)
                self.assertEqual((row.op, row.b),
                                 ("vpabsb", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # and byte memory (native #UD) and dword
                # broadcast memory (native-valid,
                # unmodelled), z with aaa=0 (native #UD),
                # writemask aaa=1 and z+aaa=1
                # (native-valid masked, unmodelled),
                # EVEX.vvvv != 1111 and EVEX.V'=0 (native
                # #UD), EVEX.R'=0 (dest xmm17+), EVEX.X=0
                # with mod=3 (src xmm19+), pp none/F3/F2
                # and m-mmmm 0F/0F3A (native #UD), opcode
                # 1F/W=0 (native #UD) and 1F/W=1 (vpabsq,
                # native-valid separate variant), legacy
                # SSSE3 and VEX AVX2 forms (native-valid,
                # unmodelled), legacy 66 prefix or REX
                # before EVEX (native #UD)
                for raw in ([0x62, 0xF2, 0x7D, 0x28, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x48, 0x1D, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x68, 0x1E, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x1C, 0x09],
                            [0x62, 0xF2, 0x7D, 0x18, 0x1D, 0x09],
                            [0x62, 0xF2, 0x7D, 0x18, 0x1E, 0x09],
                            [0x62, 0xF2, 0x7D, 0x88, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x09, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x89, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x75, 0x08, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x00, 0x1C, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x08, 0x1C, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x08, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x1C, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x1C, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x08, 0x1C, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x66, 0x0F, 0x38, 0x1C, 0xCA],
                            [0xC4, 0xE2, 0x79, 0x1C, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x1C, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x1C, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for raw, src, expect in ((CASE_B, SRC_B, EXP_B),
                                     (CASE_W, SRC_W, EXP_W),
                                     (CASE_D, SRC_D, EXP_D),
                                     (CASE_B_W1, SRC_B, EXP_B)):
                with self.subTest(mod=mod.__name__, op=raw[4]):
                    m = run(mod, raw, {1: 0, 2: src})
                    self.assertEqual(m.xmm[1], expect)
                    self.assertEqual(m.xmm[2], src)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_B, {11: 0, 12: SRC_B})
                self.assertEqual(m.xmm[11], EXP_B)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_W16, {11: 0}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC_W})
                self.assertEqual(m.xmm[11], EXP_W)
                m = run(mod, MEM_D16, {1: 0}, {1: 0x1010}, {0x1000: SRC_D})
                self.assertEqual(m.xmm[1], EXP_D)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_B, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: SRC_B})
                self.assertEqual(m.xmm[1], EXP_B)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpabsb xmm2, xmm2 (dest = src)
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x1C, 0xD2], {2: SRC_B})
                self.assertEqual(m.xmm[2], EXP_B)


if __name__ == "__main__":
    unittest.main()
