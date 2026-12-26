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
CASES = {'vpermi2b': [0x62, 0xF2, 0x6D, 0x08, 0x75, 0xCB],
         'vpermi2w': [0x62, 0xF2, 0xED, 0x08, 0x75, 0xCB],
         'vpermt2b': [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xCB],
         'vpermt2w': [0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB]}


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
                        dec(mod, raw[:4] + [0x74, 0xCB])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended dest/vvvv/r/m: xmm9, xmm10, xmm11.
                row = dec(mod, [0x62, 0x52, 0x2D, 0x08, 0x75, 0xCB])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 11))
                self.assertEqual(row.cc, 10)
                # Memory r/m and EVEX disp8 scaled by 16.
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x75, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x75, 0x48, 0x01])
                self.assertEqual(row.b[4], 16)
                self.assertEqual(row.size, 7)

    def test_execute(self):
        dest_b = pack(1, list(range(10, 26)))
        second_b = pack(1, list(range(40, 56)))
        index_b = pack(1, [31, 0, 17, 16, 5, 20, 15, 1,
                           30, 2, 18, 3, 19, 4, 21, 6])
        want_b = pack(1, [55, 10, 41, 40, 15, 44, 25, 11,
                          54, 12, 42, 13, 43, 14, 45, 16])
        dest_w = pack(2, list(range(100, 108)))
        second_w = pack(2, list(range(200, 208)))
        index_w = pack(2, [15, 0, 9, 8, 3, 12, 7, 1])
        want_w = pack(2, [207, 100, 201, 200, 103, 204, 107, 101])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # i2b: index in vvvv (xmm2), table hi in r/m.
                m = run(mod, CASES["vpermi2b"],
                        {1: dest_b, 2: index_b, 3: second_b})
                self.assertEqual(m.xmm[1], want_b)
                # t2b: table hi in vvvv, index in r/m.
                m = run(mod, CASES["vpermt2b"],
                        {1: dest_b, 2: second_b, 3: index_b})
                self.assertEqual(m.xmm[1], want_b)
                # High index bits are ignored (byte: low 5).
                junk = pack(1, [0xFF, 0xE0, 0xF1, 0xD0, 0x25, 0x94,
                                0x8F, 0x61, 0xBE, 0x42, 0xD2, 0x83,
                                0xF3, 0x24, 0xB5, 0x46])
                m = run(mod, CASES["vpermi2b"],
                        {1: dest_b, 2: junk, 3: second_b})
                self.assertEqual(m.xmm[1], want_b)
                # Word forms, both directions (index low 4).
                m = run(mod, CASES["vpermi2w"],
                        {1: dest_w, 2: index_w, 3: second_w})
                self.assertEqual(m.xmm[1], want_w)
                m = run(mod, CASES["vpermt2w"],
                        {1: dest_w, 2: second_w, 3: index_w})
                self.assertEqual(m.xmm[1], want_w)
                junk_w = pack(2, [0xFFF0 | v for v in
                                  [15, 0, 9, 8, 3, 12, 7, 1]])
                m = run(mod, CASES["vpermt2w"],
                        {1: dest_w, 2: second_w, 3: junk_w})
                self.assertEqual(m.xmm[1], want_w)
                # Memory table second half (i2b, [rax]).
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x75, 0x08],
                        {1: dest_b, 2: index_b},
                        {0: 0x1000}, {0x1000: second_b})
                self.assertEqual(m.xmm[1], want_b)
                # Memory index (t2b, [rax+16] via scaled disp8).
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0x48, 0x01],
                        {1: dest_b, 2: second_b},
                        {0: 0x1000}, {0x1010: index_b})
                self.assertEqual(m.xmm[1], want_b)

if __name__ == "__main__":
    unittest.main()
