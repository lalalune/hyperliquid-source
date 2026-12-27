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


# {evex} vpmuldq/vpmuludq xmm1, xmm2, xmm3 (objdump-verified, EVEX.W=1)
CASE_D = [0x62, 0xF2, 0xED, 0x08, 0x28, 0xCB]
CASE_U = [0x62, 0xF1, 0xED, 0x08, 0xF4, 0xCB]
# vpmuldq/vpmuludq xmm11, xmm10, xmm12 (high registers)
HIGH_D = [0x62, 0x52, 0xAD, 0x08, 0x28, 0xDC]
HIGH_U = [0x62, 0x51, 0xAD, 0x08, 0xF4, 0xDC]
# vpmuldq xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_D = [0x62, 0xF2, 0xED, 0x08, 0x28, 0x09]
MEM_D16 = [0x62, 0xF2, 0xED, 0x08, 0x28, 0x49, 0x01]
# vpmuludq xmm1, xmm2, [rcx-16]
MEM_U16 = [0x62, 0xF1, 0xED, 0x08, 0xF4, 0x49, 0xFF]
# vpmuldq xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_D = [0x62, 0xB2, 0xED, 0x08, 0x28, 0x0C, 0x01]

# Native vectors (AVX512F/VL execution): dword lanes
# src1 -2,12345,100000,-999  src2 3,-777,-100000,555
# even lanes only: signed qwords -6 and -10000000000,
# unsigned qwords 0xfffffffe*3 and 100000*0xfffe7960;
# odd lanes (12345/-777, -999/555) are ignored.
SRC1 = 0xFFFFFC19000186A000003039FFFFFFFE
SRC2 = 0x0000022BFFFE7960FFFFFCF700000003
EXPECT_D = 0xFFFFFFFDABF41C00FFFFFFFFFFFFFFFA
EXPECT_U = 0x0001869DABF41C0000000002FFFFFFFA


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmuldq", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_U)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmuludq", ("x", 1), ("x", 3), 2))
                for raw, op in ((HIGH_D, "vpmuldq"), (HIGH_U, "vpmuludq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_D)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_U16)
                self.assertEqual((row.op, row.b),
                                 ("vpmuludq", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_D)
                self.assertEqual((row.op, row.b),
                                 ("vpmuldq", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # (native #UD) and EVEX.b memory (native
                # qword broadcast {1to2}, unmodelled),
                # z with aaa=0 (native #UD), writemask
                # aaa=1 and z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (src1 xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (src2 xmm19+), EVEX.W=0 (native
                # #UD, both), pp none/F2/F3 and mismatched
                # m-mmmm (native #UD), opcode 29 (0F38)
                # and F5 (0F, vpmaddwd; different
                # instructions), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # forms (valid AVX, separate variants)
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x28, 0xCB],
                            [0x62, 0xF1, 0xED, 0x48, 0xF4, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x28, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x28, 0xCB],
                            [0x62, 0xF1, 0xED, 0x18, 0xF4, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x28, 0x09],
                            [0x62, 0xF1, 0xED, 0x18, 0xF4, 0x09],
                            [0x62, 0xF2, 0xED, 0x88, 0x28, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x28, 0xCB],
                            [0x62, 0xF1, 0xED, 0x89, 0xF4, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x28, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x28, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x28, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x28, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xF4, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x28, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x28, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x28, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x08, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x08, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x08, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x28, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0xF4, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x28, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0xF4, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x29, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0xF5, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x28, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x28, 0xCB],
                            [0xC4, 0xE2, 0x69, 0x28, 0xCB],
                            [0xC5, 0xE9, 0xF4, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmuldq"):
                m = run(mod, CASE_D, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_D)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], SRC2)
            with self.subTest(mod=mod.__name__, op="vpmuludq"):
                m = run(mod, CASE_U, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_U)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_D, {11: 0, 10: SRC1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT_D)
                m = run(mod, HIGH_U, {11: 0, 10: SRC1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT_U)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_D16, {1: 0, 2: SRC1}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_D)
                m = run(mod, MEM_U16, {1: 0, 2: SRC1}, {1: 0x1010},
                        {0x1000: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_U)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_D, {1: 0, 2: SRC1}, {1: 0x1000, 8: 16},
                        {0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_D)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmuldq xmm1, xmm1, xmm3 (native-verified);
                # vpmuludq xmm3, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0xF5, 0x08, 0x28, 0xCB],
                        {1: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_D)
                m = run(mod, [0x62, 0xF1, 0xED, 0x08, 0xF4, 0xDB],
                        {2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[3], EXPECT_U)


if __name__ == "__main__":
    unittest.main()
