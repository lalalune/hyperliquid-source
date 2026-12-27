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


# vpandnd xmm1, xmm2, xmm3 / vpandnq xmm1, xmm2, xmm3
CASE_D = [0x62, 0xF1, 0x6D, 0x08, 0xDF, 0xCB]
CASE_Q = [0x62, 0xF1, 0xED, 0x08, 0xDF, 0xCB]
HIGH_D = [0x62, 0x51, 0x2D, 0x08, 0xDF, 0xD9]
HIGH_Q = [0x62, 0x51, 0xAD, 0x08, 0xDF, 0xD9]
MEM_D = [0x62, 0xF1, 0x6D, 0x08, 0xDF, 0x09]
MEM16_Q = [0x62, 0xF1, 0xED, 0x08, 0xDF, 0x49, 0x01]
SIB_D = [0x62, 0xD1, 0x6D, 0x08, 0xDF, 0x4C, 0x80, 0x01]
ALIAS_V = [0x62, 0xF1, 0x75, 0x08, 0xDF, 0xCB]
ALIAS_R = [0x62, 0xF1, 0x6D, 0x08, 0xDF, 0xC9]

SRC1 = 0xFF00FF00FF00FF00F0F0F0F0F0F0F0F0
SRC2 = 0xF0F00F0FF0F00F0F0FF00FF00FF00FF0
EXPECT = (~SRC1) & SRC2


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpandnd", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpandnq", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, HIGH_Q)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 10))
                row = dec(mod, MEM_D)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16_Q)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB_D)
                self.assertEqual((row.b, row.size),
                                 (("m", 8, 0, 4, 16, False), 8))
                for raw in ([0x62, 0xF1, 0x6D, 0x28, 0xDF, 0xCB],
                            [0x62, 0xF1, 0xED, 0x48, 0xDF, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xDF, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xDF, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xDF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xDF, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xDF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0xDF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xDF, 0xCB],
                            [0x62, 0xF1, 0xED, 0x09, 0xDF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xDF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xDF, 0x09],
                            [0x62, 0xF1, 0xED, 0x18, 0xDF, 0x09],
                            [0x62, 0xE1, 0x6D, 0x08, 0xDF, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0xDF, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xDF, 0xCC],
                            [0x62, 0xF1, 0x6D, 0x08, 0xDA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xDC, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xDF, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0xDF, 0xCB],
                            [0xC5, 0xE9, 0xDF, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw in (CASE_D, CASE_Q):
                    m = run(mod, raw, {2: SRC1, 3: SRC2})
                    self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, HIGH_D, {10: SRC1, 9: SRC2})
                self.assertEqual(m.xmm[11], EXPECT)
                m = run(mod, MEM16_Q, {2: SRC1},
                        {1: 0x1000}, {0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, SIB_D, {2: SRC1},
                        {8: 0x1000, 0: 0}, {0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, ALIAS_V, {1: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, ALIAS_R, {1: SRC2, 2: SRC1})
                self.assertEqual(m.xmm[1], EXPECT)


if __name__ == "__main__":
    unittest.main()
