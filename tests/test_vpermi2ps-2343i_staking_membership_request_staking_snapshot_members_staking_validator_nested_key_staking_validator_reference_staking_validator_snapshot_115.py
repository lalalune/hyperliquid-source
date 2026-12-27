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


# vpermi2ps xmm1, xmm2, xmm3: dest holds indices, xmm2 table1
CASE_I = [0x62, 0xF2, 0x6D, 0x08, 0x77, 0xCB]
# vpermt2ps xmm1, xmm2, xmm3: dest table1, xmm2 indices
CASE_T = [0x62, 0xF2, 0x6D, 0x08, 0x7F, 0xCB]
HIGH_I = [0x62, 0x52, 0x2D, 0x08, 0x77, 0xD9]
HIGH_T = [0x62, 0x52, 0x2D, 0x08, 0x7F, 0xD9]
MEM_I = [0x62, 0xF2, 0x6D, 0x08, 0x77, 0x09]
MEM16_I = [0x62, 0xF2, 0x6D, 0x08, 0x77, 0x49, 0x01]
MEM16_T = [0x62, 0xF2, 0x6D, 0x08, 0x7F, 0x49, 0x01]
SIB_I = [0x62, 0xD2, 0x6D, 0x08, 0x77, 0x4C, 0x80, 0x01]
ALIAS_I_V = [0x62, 0xF2, 0x75, 0x08, 0x77, 0xCB]
ALIAS_I_R = [0x62, 0xF2, 0x6D, 0x08, 0x77, 0xC9]
ALIAS_T_V = [0x62, 0xF2, 0x75, 0x08, 0x7F, 0xCB]
ALIAS_T_R = [0x62, 0xF2, 0x6D, 0x08, 0x7F, 0xC9]


def pack(dwords):
    return sum(w << (32 * i) for i, w in enumerate(dwords))


IDX = pack([0, 1, 4, 7])
TABLE1 = pack([100, 101, 102, 103])
TABLE2 = pack([200, 201, 202, 203])
EXPECT = pack([100, 101, 200, 203])
IDX_HI = pack([0xFFFFFFF8, 0x12345679, 0x80000006, 0xFFFFFFFC])
EXPECT_HI = pack([100, 101, 202, 200])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_I)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpermi2ps", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, CASE_T)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpermt2ps", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, HIGH_I)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 10))
                row = dec(mod, MEM_I)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16_T)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB_I)
                self.assertEqual((row.b, row.size),
                                 (("m", 8, 0, 4, 16, False), 8))
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x7F, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x7F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x77, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x77, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x7F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x7F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x77, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x77, 0x09],
                            [0x62, 0xE2, 0x6D, 0x08, 0x77, 0xE3],
                            [0x62, 0xF2, 0x5D, 0x00, 0x77, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x77, 0xCC],
                            [0x62, 0xF2, 0x6D, 0x08, 0x76, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x7E, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x77, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x7F, 0xCB],
                            [0xC4, 0xE2, 0x6D, 0x77, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="i2ps"):
                m = run(mod, CASE_I, {1: IDX, 2: TABLE1, 3: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, CASE_I, {1: IDX_HI, 2: TABLE1, 3: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT_HI)
                m = run(mod, HIGH_I, {11: IDX, 10: TABLE1, 9: TABLE2})
                self.assertEqual(m.xmm[11], EXPECT)
                m = run(mod, MEM16_I, {1: IDX, 2: TABLE1},
                        {1: 0x1000}, {0x1010: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, SIB_I, {1: IDX, 2: TABLE1},
                        {8: 0x1000, 0: 0}, {0x1010: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, ALIAS_I_V, {1: IDX, 3: TABLE2})
                self.assertEqual(m.xmm[1], pack([0, 1, 200, 203]))
                m = run(mod, ALIAS_I_R, {1: IDX, 2: TABLE1})
                self.assertEqual(m.xmm[1], pack([100, 101, 0, 7]))
            with self.subTest(mod=mod.__name__, op="t2ps"):
                m = run(mod, CASE_T, {1: TABLE1, 2: IDX, 3: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, CASE_T, {1: TABLE1, 2: IDX_HI, 3: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT_HI)
                m = run(mod, HIGH_T, {11: TABLE1, 10: IDX, 9: TABLE2})
                self.assertEqual(m.xmm[11], EXPECT)
                m = run(mod, MEM16_T, {1: TABLE1, 2: IDX},
                        {1: 0x1000}, {0x1010: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, ALIAS_T_V, {1: TABLE1, 3: TABLE2})
                self.assertEqual(m.xmm[1], pack([200, 201, 202, 203]))
                m = run(mod, ALIAS_T_R, {1: TABLE1, 2: IDX})
                self.assertEqual(m.xmm[1], pack([100, 101, 100, 103]))


if __name__ == "__main__":
    unittest.main()
