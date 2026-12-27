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


# vmovlhps xmm1, xmm2, xmm3 (canonical 2-byte VEX)
CASE = [0xC5, 0xE8, 0x16, 0xCB]


def packq(lo, hi):
    return lo | hi << 64


S1 = packq(0x1111111122222222, 0x3333333344444444)
S2 = packq(0x5555555566666666, 0x7777777788888888)
EXPECT = packq(0x1111111122222222, 0x5555555566666666)
OLD = packq(0xAABBCCDDEEFF0011, 0x1234567890ABCDEF)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vmovlhps", ("x", 1), ("x", 3), 2, 4, 8))
                # 3-byte VEX form: W ignored, W0 and W1 alike
                for raw in ([0xC4, 0xE1, 0x68, 0x16, 0xCB],
                            [0xC4, 0xE1, 0xE8, 0x16, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc,
                                      row.size, row.width),
                                     ("vmovlhps", ("x", 1), ("x", 3),
                                      2, 5, 8))
                # vmovlhps xmm9, xmm10, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x28, 0x16, 0xCB])
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 9), ("x", 11), 10, 8))
                # Memory form (vmovhps), L=1, pp 66/F3/F2 in
                # C5 and C4 forms, m-mmmm 0F38/0F3A/none,
                # opcode 12 vmovlps/vmovhlps, legacy 66/F3
                # prefix or REX before VEX, and the EVEX
                # form are rejected.
                for raw in ([0xC5, 0xE8, 0x16, 0x48, 0x10],
                            [0xC5, 0xE8, 0x16, 0x08],
                            [0xC4, 0xE1, 0x68, 0x16, 0x48, 0x10],
                            [0xC5, 0xEC, 0x16, 0xCB],
                            [0xC5, 0xE9, 0x16, 0xCB],
                            [0xC5, 0xEA, 0x16, 0xCB],
                            [0xC5, 0xEB, 0x16, 0xCB],
                            [0xC4, 0xE1, 0x6C, 0x16, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x16, 0xCB],
                            [0xC4, 0xE1, 0x6A, 0x16, 0xCB],
                            [0xC4, 0xE1, 0x6B, 0x16, 0xCB],
                            [0xC4, 0xE2, 0x68, 0x16, 0xCB],
                            [0xC4, 0xE3, 0x68, 0x16, 0xCB],
                            [0xC4, 0xE0, 0x68, 0x16, 0xCB],
                            [0xC5, 0xE8, 0x12, 0xCB],
                            [0x66, 0xC5, 0xE8, 0x16, 0xCB],
                            [0xF3, 0xC5, 0xE8, 0x16, 0xCB],
                            [0x48, 0xC5, 0xE8, 0x16, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x08, 0x16, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native: dest low from src1 low, dest high
                # from src2 low; source uppers and old dest
                # ignored, sources unchanged.
                m = run(mod, CASE, {1: OLD, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual((m.xmm[2], m.xmm[3]), (S1, S2))
            with self.subTest(mod=mod.__name__, op="c4-w0-w1"):
                for raw in ([0xC4, 0xE1, 0x68, 0x16, 0xCB],
                            [0xC4, 0xE1, 0xE8, 0x16, 0xCB]):
                    m = run(mod, raw, {1: OLD, 2: S1, 3: S2})
                    self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x28, 0x16, 0xCB],
                        {9: OLD, 10: S1, 11: S2})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vmovlhps xmm2, xmm2, xmm3
                m = run(mod, [0xC5, 0xE8, 0x16, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vmovlhps xmm3, xmm2, xmm3
                m = run(mod, [0xC5, 0xE8, 0x16, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-both"):
                # vmovlhps xmm5, xmm5, xmm5: both quadwords
                # become the old low quadword (native).
                m = run(mod, [0xC5, 0xD0, 0x16, 0xED], {5: S1})
                self.assertEqual(m.xmm[5],
                                 packq(0x1111111122222222,
                                       0x1111111122222222))
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASE, {1: OLD, 2: 0, 3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
