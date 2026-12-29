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


# vpxord/vpxorq xmm1, xmm2, xmm3 (EVEX.128.66.0F EF /r)
CASE_D = [0x62, 0xF1, 0x6D, 0x08, 0xEF, 0xCB]
CASE_Q = [0x62, 0xF1, 0xED, 0x08, 0xEF, 0xCB]
HIGH_Q = [0x62, 0x51, 0xAD, 0x08, 0xEF, 0xCB]
MEM_D = [0x62, 0xF1, 0x6D, 0x08, 0xEF, 0x08]
MEM16_Q = [0x62, 0xF1, 0xED, 0x08, 0xEF, 0x48, 0x01]
SIB_D = [0x62, 0xF1, 0x6D, 0x08, 0xEF, 0x4C, 0x48, 0x01]
ALIAS_D_V = [0x62, 0xF1, 0x6D, 0x08, 0xEF, 0xD3]
ALIAS_Q_R = [0x62, 0xF1, 0xED, 0x08, 0xEF, 0xDB]

A = 0x0123456789ABCDEFFEDCBA9876543210
B = 0xAA99887766554433221100AA55F00FFF
# Native-verified A ^ B
EXPECT = 0xABBACD10EFFE89DCDCCDBA3223A43DEF
M = 0xA55AF00F18244281_8040201008040201
# Native-verified A ^ M
EXPECT_M = 0xA479B568918F8F6E7E9C9A887E503011


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpxord", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpxorq", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, HIGH_Q)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                row = dec(mod, MEM_D)
                self.assertEqual(row.b, ("m", 0, None, 1, 0, False))
                row = dec(mod, MEM16_Q)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, SIB_D)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, 1, 2, 16, False), 8))
                # ymm/zmm, L'L=11, pp none/F3/F2,
                # m-mmmm 0F38, EVEX.b reg/mem,
                # z with aaa=0, masked, dest
                # xmm16 (R'=0), src1 xmm16+
                # (V'=0), src2 xmm16+ (X=0),
                # other opcode, legacy/REX
                # prefix before EVEX, VEX form.
                for raw in ([0x62, 0xF1, 0x6D, 0x28, 0xEF, 0xCB],
                            [0x62, 0xF1, 0xED, 0x48, 0xEF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0xEF, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xEF, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xEF, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xEF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xEF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xEF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xEF, 0x08],
                            [0x62, 0xF1, 0x6D, 0x88, 0xEF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0xEF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0xEF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xEF, 0xC3],
                            [0x62, 0xF1, 0x6D, 0x00, 0xEF, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xEF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xEE, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xEF, 0xCB],
                            [0x48, 0x62, 0xF1, 0xED, 0x08, 0xEF, 0xCB],
                            [0xC5, 0xE9, 0xEF, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="d"):
                m = run(mod, CASE_D, {1: (1 << 128) - 1, 2: A, 3: B})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_D, {2: A}, {0: 0x1000}, {0x1000: M})
                self.assertEqual(m.xmm[1], EXPECT_M)
                m = run(mod, SIB_D, {2: A}, {0: 0x1000, 1: 0},
                        {0x1010: M})
                self.assertEqual(m.xmm[1], EXPECT_M)
                m = run(mod, ALIAS_D_V, {2: A, 3: B})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="q"):
                m = run(mod, CASE_Q, {1: (1 << 128) - 1, 2: A, 3: B})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, HIGH_Q, {10: A, 11: B})
                self.assertEqual(m.xmm[9], EXPECT)
                m = run(mod, MEM16_Q, {2: A}, {0: 0x1000},
                        {0x1010: M})
                self.assertEqual(m.xmm[1], EXPECT_M)
                m = run(mod, ALIAS_Q_R, {2: A, 3: B})
                self.assertEqual(m.xmm[3], EXPECT)
                m = run(mod, CASE_Q, {2: A, 3: A})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
