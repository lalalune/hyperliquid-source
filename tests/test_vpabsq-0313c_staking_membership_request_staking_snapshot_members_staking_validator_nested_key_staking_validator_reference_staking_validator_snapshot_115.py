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


# EVEX vpabsq xmm1, xmm2 (objdump-verified)
CASE_Q = [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCA]
# vpabsq xmm11, xmm12 (high registers)
HIGH_Q = [0x62, 0x52, 0xFD, 0x08, 0x1F, 0xDC]
# vpabsq xmm11, [rcx+16] (disp8=1 scaled by 16)
MEM_Q16 = [0x62, 0x72, 0xFD, 0x08, 0x1F, 0x59, 0x01]
# vpabsq xmm1, [rcx-16]
MEM_QM16 = [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0x49, 0xFF]
# vpabsq xmm1, [rcx+r8] (EVEX.X SIB index extension)
SIB_Q = [0x62, 0xB2, 0xFD, 0x08, 0x1F, 0x0C, 0x01]

# Native vectors (AVX512F/VL execution), packed LE.
SRC_Q = int.from_bytes(struct.pack("<2q", -9223372036854775808, -1), "little")
EXP_Q = int.from_bytes(struct.pack("<2Q", 0x8000000000000000, 1), "little")
SRC_Q2 = int.from_bytes(struct.pack("<2q", 0, 9223372036854775807), "little")
EXP_Q2 = SRC_Q2
SRC_Q3 = int.from_bytes(struct.pack("<2q", -5, 1234567890123), "little")
EXP_Q3 = int.from_bytes(struct.pack("<2Q", 5, 1234567890123), "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpabsq", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH_Q)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpabsq", ("x", 11), ("x", 12)))
                row = dec(mod, MEM_Q16)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vpabsq", ("x", 11),
                                  ("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_QM16)
                self.assertEqual((row.op, row.b),
                                 ("vpabsq", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_Q)
                self.assertEqual((row.op, row.b),
                                 ("vpabsq", ("m", 1, 8, 1, 0, False)))
                # EVEX.W=0 (native #UD), opcodes 1C/1D
                # (vpabsb/vpabsw, native-valid separate
                # variants) and 1E/W=1 (native #UD),
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # (native #UD) and qword broadcast memory
                # (native-valid, unmodelled), z with aaa=0
                # (native #UD), writemask aaa=1 and
                # z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.vvvv != 1111 and
                # EVEX.V'=0 (native #UD), EVEX.R'=0 (dest
                # xmm17+), EVEX.X=0 with mod=3 (src
                # xmm19+), pp none/F3/F2 and m-mmmm 0F
                # (native #UD) and 0F3A, legacy/VEX 1F
                # (native #UD; vpabsq is EVEX-only),
                # legacy 66 prefix or REX before EVEX
                # (native #UD)
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x1C, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x1D, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x1E, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x28, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x48, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x68, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x18, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x18, 0x1F, 0x09],
                            [0x62, 0xF2, 0xFD, 0x88, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x09, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x89, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xF5, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x00, 0x1F, 0xCA],
                            [0x62, 0xE2, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x62, 0xB2, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFC, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF2, 0xFF, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x62, 0xF3, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x66, 0x0F, 0x38, 0x1F, 0xCA],
                            [0xC4, 0xE2, 0xF9, 0x1F, 0xCA],
                            [0x66, 0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCA],
                            [0x48, 0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for src, expect in ((SRC_Q, EXP_Q), (SRC_Q2, EXP_Q2),
                                (SRC_Q3, EXP_Q3)):
                with self.subTest(mod=mod.__name__, src=src):
                    m = run(mod, CASE_Q, {1: 0, 2: src})
                    self.assertEqual(m.xmm[1], expect)
                    self.assertEqual(m.xmm[2], src)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_Q, {11: 0, 12: SRC_Q})
                self.assertEqual(m.xmm[11], EXP_Q)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_Q16, {11: 0}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC_Q3})
                self.assertEqual(m.xmm[11], EXP_Q3)
                m = run(mod, MEM_QM16, {1: 0}, {1: 0x1010}, {0x1000: SRC_Q})
                self.assertEqual(m.xmm[1], EXP_Q)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_Q, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: SRC_Q})
                self.assertEqual(m.xmm[1], EXP_Q)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpabsq xmm2, xmm2 (dest = src)
                m = run(mod, [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xD2], {2: SRC_Q})
                self.assertEqual(m.xmm[2], EXP_Q)


if __name__ == "__main__":
    unittest.main()
