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


# EVEX.128 vpaddb/vpsubb xmm1, xmm2, xmm3 (objdump-verified)
CASE_B = [0x62, 0xF1, 0x6D, 0x08, 0xFC, 0xCB]
CASE_S = [0x62, 0xF1, 0x6D, 0x08, 0xF8, 0xCB]
# EVEX.W=1 is ignored for both (native and objdump verified)
CASE_B_W1 = [0x62, 0xF1, 0xED, 0x08, 0xFC, 0xCB]
CASE_S_W1 = [0x62, 0xF1, 0xED, 0x08, 0xF8, 0xCB]
# vpaddb/vpsubb xmm11, xmm12, xmm13 (high registers)
HIGH_B = [0x62, 0x51, 0x1D, 0x08, 0xFC, 0xDD]
HIGH_S = [0x62, 0x51, 0x1D, 0x08, 0xF8, 0xDD]
# vpaddb xmm1, xmm2, [rcx+16] (disp8=1 scaled by 16)
MEM_B = [0x62, 0xF1, 0x6D, 0x08, 0xFC, 0x49, 0x01]
# vpsubb xmm1, xmm2, [rcx-16] (disp8=-1 scaled by 16)
MEM_S_NEG = [0x62, 0xF1, 0x6D, 0x08, 0xF8, 0x49, 0xFF]
# vpaddb xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_B = [0x62, 0xB1, 0x6D, 0x08, 0xFC, 0x0C, 0x01]

# Native vectors (AVX512BW/VL execution), packed little-endian.
# Byte lanes wrap: 0xff+1=0, 0x80+0x80=0, 0x00-1=0xff.
S1 = 0x8001FFFE0000123400017FFF8000FFFF
S2 = 0x7FFF0002ABCD1111FFFF000180000001
EXPECT_B = 0xFF00FF00ABCD2345FF007F000000FF00
EXPECT_S = 0x0102FFFC5533012301027FFE0000FFFE


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_B)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpaddb", ("x", 1), ("x", 3), 2, 6, 16))
                for raw, op in ((CASE_S, "vpsubb"), (CASE_B_W1, "vpaddb"),
                                (CASE_S_W1, "vpsubb")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 1), ("x", 3), 2))
                for raw, op in ((HIGH_B, "vpaddb"), (HIGH_S, "vpsubb")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 13), 12))
                row = dec(mod, MEM_B)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpaddb", ("x", 1),
                                  ("m", 1, None, 1, 16, False), 2, 7))
                row = dec(mod, MEM_S_NEG)
                self.assertEqual((row.op, row.b),
                                 ("vpsubb", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_B)
                self.assertEqual((row.op, row.b),
                                 ("vpaddb", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # and memory for both opcodes (native
                # #UD, no byte broadcast), z with aaa=0
                # (native #UD), writemask aaa=1 and
                # z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.R'=0 (dest
                # xmm16-31), EVEX.V'=0 (src1 xmm16-31)
                # and EVEX.X=0 with mod=3 (src2
                # xmm16-31), pp none/F2/F3 and m-mmmm
                # 0F38/0F3A/00 (native #UD), opcode FD
                # (vpaddw), FE (vpaddd) and D4 W=1
                # (vpaddq) / W=0 (native #UD), reserved
                # EVEX bits, legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # forms (valid AVX, separate variants)
                for raw in ([0x62, 0xF1, 0x6D, 0x28, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xFC, 0x09],
                            [0x62, 0xF1, 0x6D, 0x18, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xF8, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0xF8, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0xFC, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xF8, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xFD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xFE, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF1, 0x69, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0xFC, 0xCB],
                            [0xC5, 0xED, 0xFC, 0xCB],
                            [0xC5, 0xED, 0xF8, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpaddb"):
                m = run(mod, CASE_B, {1: 0, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT_B)
                self.assertEqual((m.xmm[2], m.xmm[3]), (S1, S2))
                m = run(mod, CASE_B_W1, {1: 0, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT_B)
            with self.subTest(mod=mod.__name__, op="vpsubb"):
                m = run(mod, CASE_S, {1: 0, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT_S)
                m = run(mod, CASE_S_W1, {1: 0, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT_S)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_B, {11: 0, 12: S1, 13: S2})
                self.assertEqual(m.xmm[11], EXPECT_B)
                m = run(mod, HIGH_S, {11: 0, 12: S1, 13: S2})
                self.assertEqual(m.xmm[11], EXPECT_S)
            with self.subTest(mod=mod.__name__, op="mem"):
                junk = 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE
                m = run(mod, MEM_B, {1: 0, 2: S1}, {1: 0x1000},
                        {0x1000: junk, 0x1010: S2})
                self.assertEqual(m.xmm[1], EXPECT_B)
                m = run(mod, MEM_S_NEG, {1: 0, 2: S1}, {1: 0x1010},
                        {0x1000: S2})
                self.assertEqual(m.xmm[1], EXPECT_S)
                m = run(mod, SIB_B, {1: 0, 2: S1}, {1: 0x1000, 8: 16},
                        {0x1010: S2})
                self.assertEqual(m.xmm[1], EXPECT_B)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpaddb xmm1, xmm1, xmm3 (vvvv=1110, native)
                m = run(mod, [0x62, 0xF1, 0x75, 0x08, 0xFC, 0xCB],
                        {1: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT_B)
                # vpsubb xmm3, xmm2, xmm3 (dest aliases src2)
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF8, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT_S)


if __name__ == "__main__":
    unittest.main()
