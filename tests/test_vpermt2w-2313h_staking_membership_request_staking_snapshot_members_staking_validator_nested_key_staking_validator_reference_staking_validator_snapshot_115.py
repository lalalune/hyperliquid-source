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


# vpermt2w xmm1, xmm2, xmm3 (EVEX.128): dest/table1 xmm1,
# index xmm2, second table xmm3
CASE = [0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB]
# vpermt2w xmm11, xmm9, xmm10 (high registers)
HIGH = [0x62, 0x52, 0xB5, 0x08, 0x7D, 0xDA]
# vpermt2w xmm1, xmm2, [rcx] and [rcx+16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0xED, 0x08, 0x7D, 0x09]
MEM16 = [0x62, 0xF2, 0xED, 0x08, 0x7D, 0x49, 0x01]

# Native vectors: table1 A000-A007, index words below,
# table2 B000-B007 -> EXPECT (bit 3 picks the table,
# high index bits ignored)
TABLE1 = sum((0xA000 + i) << (16 * i) for i in range(8))
TABLE2 = sum((0xB000 + i) << (16 * i) for i in range(8))
MEMTABLE = sum((0xC000 + i) << (16 * i) for i in range(8))
INDEX = sum(v << (16 * i) for i, v in
            enumerate([0, 1, 8, 15, 7, 9, 0xFFF2, 0x123B]))
EXPECT = sum(v << (16 * i) for i, v in enumerate(
    [0xA000, 0xA001, 0xB000, 0xB007, 0xA007, 0xB001, 0xA002, 0xB003]))
EXPECT_MEM = sum(v << (16 * i) for i, v in enumerate(
    [0xA000, 0xA001, 0xC000, 0xC007, 0xA007, 0xC001, 0xA002, 0xC003]))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc, row.size),
                    ("vpermt2w", ("x", 1), ("x", 3), 2, 6))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 10), 9))
                row = dec(mod, MEM)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                # L'L=01/10/11, writemask aaa=1, z with aaa=0,
                # EVEX.b register and memory (no broadcast
                # form), pp none/F3/F2, m-mmmm none/0F/0F3A,
                # W=0 (vpermt2b), opcode 7E (vpermt2q) and
                # other opcode, EVEX.R'=0 (dest xmm16+),
                # EVEX.V'=0 (index xmm16+), legacy prefix or
                # REX before EVEX, and the VEX form
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x7D, 0x09],
                            [0x62, 0xF2, 0xEC, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x7C, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x7D, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB],
                            [0xF3, 0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB],
                            [0xC4, 0xE2, 0xED, 0x7D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="both-tables"):
                m = run(mod, CASE, {1: TABLE1, 2: INDEX, 3: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], INDEX)
                self.assertEqual(m.xmm[3], TABLE2)
                # index words 8-15: every lane from table2
                idx = sum((8 + i) << (16 * i) for i in range(8))
                m = run(mod, CASE, {1: TABLE1, 2: idx, 3: TABLE2})
                self.assertEqual(m.xmm[1], TABLE2)
                # index words 0-7: every lane from table1
                idx = sum(i << (16 * i) for i in range(8))
                m = run(mod, CASE, {1: TABLE1, 2: idx, 3: TABLE2})
                self.assertEqual(m.xmm[1], TABLE1)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM, {1: TABLE1, 2: INDEX},
                        {1: 0x1000}, {0x1000: MEMTABLE})
                self.assertEqual(m.xmm[1], EXPECT_MEM)
                m = run(mod, MEM16, {1: TABLE1, 2: INDEX},
                        {1: 0x1000}, {0x1010: MEMTABLE})
                self.assertEqual(m.xmm[1], EXPECT_MEM)
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                m = run(mod, HIGH, {11: TABLE1, 9: INDEX, 10: TABLE2})
                self.assertEqual(m.xmm[11], EXPECT)
                # vpermt2w xmm1, xmm1, xmm3: dest is table1
                # and index; old dest read first (native)
                m = run(mod, [0x62, 0xF2, 0xF5, 0x08, 0x7D, 0xCB],
                        {1: INDEX, 3: TABLE2})
                expect = sum(v << (16 * i) for i, v in enumerate(
                    [0, 1, 0xB000, 0xB007, 0x123B, 0xB001, 8, 0xB003]))
                self.assertEqual(m.xmm[1], expect)
                # vpermt2w xmm1, xmm2, xmm1: dest is table1
                # and second table; old dest read first
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x7D, 0xC9],
                        {1: TABLE1, 2: INDEX})
                expect = sum(v << (16 * i) for i, v in enumerate(
                    [0xA000, 0xA001, 0xA000, 0xA007,
                     0xA007, 0xA001, 0xA002, 0xA003]))
                self.assertEqual(m.xmm[1], expect)


if __name__ == "__main__":
    unittest.main()
