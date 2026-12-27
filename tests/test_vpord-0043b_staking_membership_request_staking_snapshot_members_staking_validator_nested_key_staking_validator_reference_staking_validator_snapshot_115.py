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


CASE_D = [0x62, 0xF1, 0x6D, 0x08, 0xEB, 0xCB]
CASE_Q = [0x62, 0xF1, 0xED, 0x08, 0xEB, 0xCB]
HIGH_D = [0x62, 0x51, 0x1D, 0x08, 0xEB, 0xDD]
HIGH_Q = [0x62, 0x51, 0x9D, 0x08, 0xEB, 0xDD]
MEM_D = [0x62, 0xF1, 0x6D, 0x08, 0xEB, 0x09]
MEM16_Q = [0x62, 0xF1, 0xED, 0x08, 0xEB, 0x49, 0x01]
SIB_D = [0x62, 0xB1, 0x6D, 0x08, 0xEB, 0x0C, 0x01]
ALIAS_D_V = [0x62, 0xF1, 0x75, 0x08, 0xEB, 0xCB]
ALIAS_D_R = [0x62, 0xF1, 0x6D, 0x08, 0xEB, 0xC9]
ALIAS_Q_V = [0x62, 0xF1, 0xF5, 0x08, 0xEB, 0xCB]
ALIAS_Q_R = [0x62, 0xF1, 0xED, 0x08, 0xEB, 0xC9]

A = 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
B = 0x33333333333333333333333333333333
EXPECT = 0x3F3F3F3F3F3F3F3F3F3F3F3F3F3F3F3F


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpord", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vporq", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, HIGH_D)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 13), 12))
                row = dec(mod, MEM_D)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16_Q)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB_D)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, 8, 1, 0, False), 7))
                # L'L=01/10 (ymm/zmm), L'L=11, pp none/F3/F2,
                # EVEX.b register (#UD) and memory (broadcast),
                # z with aaa=0, writemask aaa=1, m-mmmm
                # 0F38/0F3A/00, EVEX.R'=0 (dest xmm16),
                # EVEX.V'=0 (src1 xmm18), EVEX.X=0 register
                # src2 (xmm19), other opcode, legacy prefix or
                # REX before EVEX, VEX form (AVX vpor)
                for raw in ([0x62, 0xF1, 0x6D, 0x28, 0xEB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x48, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xEB, 0x09],
                            [0x62, 0xF1, 0xED, 0x18, 0xEB, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0xEB, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xEB, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xEB, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0xEB, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xEB, 0xC3],
                            [0x62, 0xF1, 0x6D, 0x00, 0xEB, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x00, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xEB, 0xCB],
                            [0x48, 0x62, 0xF1, 0xED, 0x08, 0xEB, 0xCB],
                            [0xC5, 0xE9, 0xEB, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="d"):
                m = run(mod, CASE_D, {2: A, 3: B})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, HIGH_D, {12: A, 13: B})
                self.assertEqual(m.xmm[11], EXPECT)
                m = run(mod, MEM_D, {2: A}, {1: 0x1000},
                        {0x1000: B})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, SIB_D, {2: A}, {1: 0x1000, 8: 0x20},
                        {0x1020: B})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, ALIAS_D_V, {1: A, 3: B})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, ALIAS_D_R, {1: B, 2: A})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="q"):
                m = run(mod, CASE_Q, {2: A, 3: B})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, HIGH_Q, {12: A, 13: B})
                self.assertEqual(m.xmm[11], EXPECT)
                m = run(mod, MEM16_Q, {2: A}, {1: 0x1000},
                        {0x1010: B})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, ALIAS_Q_V, {1: A, 3: B})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, ALIAS_Q_R, {1: B, 2: A})
                self.assertEqual(m.xmm[1], EXPECT)


if __name__ == "__main__":
    unittest.main()
