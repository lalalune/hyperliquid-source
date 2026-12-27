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


# EVEX.128 vpsadbw xmm1, xmm2, xmm3 (objdump-verified)
CASE = [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0xCB]
# EVEX.W=1 is ignored (native and objdump verified)
CASE_W1 = [0x62, 0xF1, 0xED, 0x08, 0xF6, 0xCB]
# vpsadbw xmm11, xmm12, xmm13 (high registers)
HIGH = [0x62, 0x51, 0x1D, 0x08, 0xF6, 0xDD]
# vpsadbw xmm1, xmm2, [rcx+16] (disp8=1 scaled by 16)
MEM = [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0x49, 0x01]
# vpsadbw xmm1, xmm2, [rcx-16] (disp8=-1 scaled by 16)
MEM_NEG = [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0x49, 0xFF]
# vpsadbw xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB = [0x62, 0xB1, 0x6D, 0x08, 0xF6, 0x0C, 0x01]

# Native vectors (AVX512BW/VL execution), packed little-endian.
# Low 8 byte abs-diffs sum to 591 (incl. 0 vs 255), high 8 to
# 2040 (255 vs 0 eight times); all other dest bits zero.
S1 = 0xFFFFFFFFFFFFFFFF281E140A80FF0100
S2 = 0x00000000000000000A141E28800000FF
EXPECT = 0x00000000000007F8000000000000024F


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpsadbw", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsadbw", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsadbw", ("x", 11), ("x", 13), 12))
                row = dec(mod, MEM)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpsadbw", ("x", 1),
                                  ("m", 1, None, 1, 16, False), 2, 7))
                row = dec(mod, MEM_NEG)
                self.assertEqual((row.op, row.b),
                                 ("vpsadbw", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB)
                self.assertEqual((row.op, row.b),
                                 ("vpsadbw", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # and memory (native #UD, no
                # broadcast), z with aaa=0 and aaa=1
                # with or without z (native #UD; no
                # writemask form), EVEX.R'=0 (dest
                # xmm16-31), EVEX.V'=0 (src1 xmm16-31)
                # and EVEX.X=0 with mod=3 (src2
                # xmm16-31), pp none/F2/F3 and m-mmmm
                # 0F38/0F3A/00 (native #UD), opcode FC
                # (vpaddb) and 67 (vpackuswb), reserved
                # EVEX bits, legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # form (valid AVX, separate variant)
                for raw in ([0x62, 0xF1, 0x6D, 0x28, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xF6, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0xF6, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0xF6, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xFC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x67, 0xCB],
                            [0x62, 0xF1, 0x69, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0xF6, 0xCB],
                            [0xC5, 0xE9, 0xF6, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: 0xEEEE, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual((m.xmm[2], m.xmm[3]), (S1, S2))
                m = run(mod, CASE_W1, {1: 0, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, HIGH, {11: 0, 12: S1, 13: S2})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                junk = 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE
                m = run(mod, MEM, {1: 0, 2: S1}, {1: 0x1000},
                        {0x1000: junk, 0x1010: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_NEG, {1: 0, 2: S1}, {1: 0x1010},
                        {0x1000: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, SIB, {1: 0, 2: S1}, {1: 0x1000, 8: 16},
                        {0x1010: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpsadbw xmm1, xmm1, xmm3 (vvvv=1110, native)
                m = run(mod, [0x62, 0xF1, 0x75, 0x08, 0xF6, 0xCB],
                        {1: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                # vpsadbw xmm3, xmm2, xmm3 (dest aliases src2)
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()
