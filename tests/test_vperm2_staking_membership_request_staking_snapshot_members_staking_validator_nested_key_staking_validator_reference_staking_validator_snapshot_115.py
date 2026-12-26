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


# dest xmm1, EVEX.vvvv xmm2, r/m xmm3
CASES = {'vpermi2d': [0x62, 0xF2, 0x6D, 0x08, 0x76, 0xCB],
         'vpermi2q': [0x62, 0xF2, 0xED, 0x08, 0x76, 0xCB],
         'vpermt2d': [0x62, 0xF2, 0x6D, 0x08, 0x7E, 0xCB],
         'vpermt2q': [0x62, 0xF2, 0xED, 0x08, 0x7E, 0xCB]}


def pack(size, lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= (lane & ((1 << (8 * size)) - 1)) << (8 * size * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.size, 6)
                    bad = [list(raw) for _ in range(8)]
                    bad[0][3] = 0x28  # L'L=01, 256-bit
                    bad[1][3] = 0x09  # writemask k1
                    bad[2][3] = 0x89  # k1 with zeroing
                    bad[3][2] &= ~3   # pp != 66
                    bad[4][1] = 0xF1  # mm != 0F38
                    bad[5][1] = 0xE2  # R'=0, dest xmm17
                    bad[6][3] = 0x00  # V'=0, vvvv xmm18
                    bad[7][1] = 0xB2  # X=0, r/m xmm19
                    for raw_bad in bad:
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, raw_bad)
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:4] + [0x77, 0xCB])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended dest/vvvv/r/m: xmm9, xmm10, xmm11.
                row = dec(mod, [0x62, 0x52, 0x2D, 0x08, 0x76, 0xCB])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 11))
                self.assertEqual(row.cc, 10)
                # Memory r/m and EVEX disp8 scaled by 16.
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x76, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x76, 0x48, 0x01])
                self.assertEqual(row.b[4], 16)
                self.assertEqual(row.size, 7)

    def test_execute(self):
        dest_d = pack(4, [10, 11, 12, 13])
        second_d = pack(4, [20, 21, 22, 23])
        index_d = pack(4, [7, 0, 5, 3])
        dest_q = pack(8, [100, 101])
        second_q = pack(8, [200, 201])
        index_q = pack(8, [3, 1])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # i2d: index in vvvv (xmm2), table hi in r/m.
                m = run(mod, CASES["vpermi2d"],
                        {1: dest_d, 2: index_d, 3: second_d})
                self.assertEqual(m.xmm[1],
                                 pack(4, [23, 10, 21, 13]))
                # t2d: table hi in vvvv, index in r/m.
                m = run(mod, CASES["vpermt2d"],
                        {1: dest_d, 2: second_d, 3: index_d})
                self.assertEqual(m.xmm[1],
                                 pack(4, [23, 10, 21, 13]))
                # High index bits are ignored.
                junk = pack(4, [0xFFFFFFF7, 0xFFFFFFF8,
                                0x12345675, 0xABCDEF03])
                m = run(mod, CASES["vpermi2d"],
                        {1: dest_d, 2: junk, 3: second_d})
                self.assertEqual(m.xmm[1],
                                 pack(4, [23, 10, 21, 13]))
                # qword forms, both directions.
                m = run(mod, CASES["vpermi2q"],
                        {1: dest_q, 2: index_q, 3: second_q})
                self.assertEqual(m.xmm[1], pack(8, [201, 101]))
                m = run(mod, CASES["vpermt2q"],
                        {1: dest_q, 2: second_q, 3: index_q})
                self.assertEqual(m.xmm[1], pack(8, [201, 101]))
                # Memory table second half (i2d, [rax]).
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x76, 0x08],
                        {1: dest_d, 2: index_d},
                        {0: 0x1000}, {0x1000: second_d})
                self.assertEqual(m.xmm[1],
                                 pack(4, [23, 10, 21, 13]))
                # Memory index (t2d, [rax+16] via scaled disp8).
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7E, 0x48, 0x01],
                        {1: dest_d, 2: second_d},
                        {0: 0x1000}, {0x1010: index_d})
                self.assertEqual(m.xmm[1],
                                 pack(4, [23, 10, 21, 13]))

if __name__ == "__main__":
    unittest.main()
