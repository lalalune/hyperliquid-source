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


# vpconflictd xmm1, xmm2 / vpconflictq xmm1, xmm2 (EVEX.128)
CASE_D = [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0xCA]
CASE_Q = [0x62, 0xF2, 0xFD, 0x08, 0xC4, 0xCA]
# vpconflictd xmm11, xmm10 (high registers)
HIGH = [0x62, 0x52, 0x7D, 0x08, 0xC4, 0xDA]
# vpconflictd xmm1, [rcx] and [rcx+16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0x09]
MEM16 = [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0x49, 0x01]
# broadcast forms: vpconflictd xmm1, dword [rcx] (EVEX.b),
# [rcx+4] (disp8 scaled by 4), vpconflictq xmm1, qword [rcx]
BCAST_D = [0x62, 0xF2, 0x7D, 0x18, 0xC4, 0x09]
BCAST_D4 = [0x62, 0xF2, 0x7D, 0x18, 0xC4, 0x49, 0x01]
BCAST_Q = [0x62, 0xF2, 0xFD, 0x18, 0xC4, 0x09]

# Native vectors: dwords [10, 20, 10, 20] -> [0, 0, 1, 2]
SRC_D = sum(v << (32 * i) for i, v in enumerate([10, 20, 10, 20]))
EXPECT_D = sum(v << (32 * i) for i, v in enumerate([0, 0, 1, 2]))
ALL_SAME_D = sum(7 << (32 * i) for i in range(4))
EXPECT_SAME_D = sum(v << (32 * i) for i, v in enumerate([0, 1, 3, 7]))
SRC_Q = 0x1122334455667788 | 0x1122334455667788 << 64
EXPECT_Q = 1 << 64


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpconflictd", ("x", 1), ("x", 2), 6, 0))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpconflictq", ("x", 1), ("x", 2), 0))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, MEM)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, BCAST_D4)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, None, 1, 4, False), 1))
                # L'L=01/10, pp none/F3/F2, m-mmmm 0F/0F3A,
                # EVEX.vvvv != 1111, EVEX.V'=0, z with aaa=0,
                # writemask aaa=1 (unsupported), EVEX.b with a
                # register source, EVEX.R'=0 (dest xmm16+),
                # other opcode, legacy prefix or REX before
                # EVEX, and the VEX form
                for raw in ([0x62, 0xF2, 0x7D, 0x28, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x48, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0xC4, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0xC4, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x08, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x75, 0x08, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x00, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x88, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x09, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0xC4, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x08, 0xC4, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0xC5, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0xC4, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0xC4, 0xCA],
                            [0xC4, 0xE2, 0x7D, 0xC4, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="dword"):
                m = run(mod, CASE_D, {2: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
                self.assertEqual(m.xmm[2], SRC_D)
                m = run(mod, CASE_D, {2: ALL_SAME_D})
                self.assertEqual(m.xmm[1], EXPECT_SAME_D)
                distinct = sum(v << (32 * i)
                               for i, v in enumerate([1, 2, 3, 4]))
                m = run(mod, CASE_D, {2: distinct})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="qword"):
                m = run(mod, CASE_Q, {2: SRC_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q)
                m = run(mod, CASE_Q, {2: 5 | 99 << 64})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="mem-and-broadcast"):
                m = run(mod, MEM, {}, {1: 0x1000}, {0x1000: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
                m = run(mod, MEM16, {}, {1: 0x1000}, {0x1010: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D)
                m = run(mod, BCAST_D, {}, {1: 0x1000}, {0x1000: 10})
                self.assertEqual(m.xmm[1], EXPECT_SAME_D)
                m = run(mod, BCAST_D4, {}, {1: 0x1000}, {0x1004: 10})
                self.assertEqual(m.xmm[1], EXPECT_SAME_D)
                m = run(mod, BCAST_Q, {}, {1: 0x1000},
                        {0x1000: 0x1122334455667788})
                self.assertEqual(m.xmm[1], EXPECT_Q)
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                m = run(mod, HIGH, {10: SRC_D})
                self.assertEqual(m.xmm[11], EXPECT_D)
                # vpconflictd xmm1, xmm1: dest aliases source
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0xC9],
                        {1: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D)


if __name__ == "__main__":
    unittest.main()
