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


# vptestmd k1{k2}, xmm2, xmm3
CASE = [0x62, 0xF2, 0x6D, 0x0A, 0x27, 0xCB]


def packd(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


S1 = packd([0x00000001, 0x80000000, 0xFFFFFFFF, 0x00000000])
S2 = packd([0x00000001, 0x00000001, 0x0F0F0F0F, 0xFFFFFFFF])
ONES = packd([1, 1, 1, 1])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vptestmd", ("k", 1), ("x", 3),
                                  2 | (2 << 8), 6))
                # vptestmd k7{k6}, xmm15, [rax+16]
                row = dec(mod, [0x62, 0xF2, 0x05, 0x0E, 0x27, 0x78, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vptestmd", ("k", 7), "m", 16,
                                  15 | (6 << 8), 7))
                # vptestmd k1{k2}, xmm2, [rax-16]
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x0A, 0x27, 0x48, 0xFF])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vptestmd", ("k", 1), "m", -16,
                                  2 | (2 << 8)))
                # vptestmd k0{k7}, xmm0, xmm0
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x0F, 0x27, 0xC0])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 0), ("x", 0), 0 | (7 << 8)))
                # vptestmd k1{k2}, xmm2, xmm11
                row = dec(mod, [0x62, 0xD2, 0x6D, 0x0A, 0x27, 0xCB])
                self.assertEqual(row.b, ("x", 11))
                # aaa=0 unmasked, z=1 (+aaa=0),
                # 256/512-bit, broadcast b=1
                # (reg and mem), V' cleared
                # (first source xmm18), W=1
                # vptestmq, pp=F3 vptestnmd,
                # pp none/F2, U=0, wrong mm
                # (0F/0F3A/none), opcode 26
                # vptestmb, R or R' cleared,
                # second source xmm19/xmm27.
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x8A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x27, 0x48, 0x04],
                            [0x62, 0xF2, 0x6D, 0x02, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x26, 0xCB],
                            [0x62, 0x72, 0x6D, 0x0A, 0x27, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x27, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x27, 0xCB],
                            [0x62, 0x92, 0x6D, 0x0A, 0x27, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: S1/S2 AND is
            # nonzero in lanes 0 and 2
            # (result 0x5); ONES/ONES gives
            # 0xF.  Destination k1 starts
            # at 0xF unless noted; old
            # destination never merges.
            cases = [
                ("mask5", S1, S2, 0x5, 0x5),
                ("maskA", S1, S2, 0xA, 0x0),
                ("mask0", S1, S2, 0x0, 0x0),
                ("mask-ffff", S1, S2, 0xFFFF, 0x5),
                ("mask1", S1, S2, 0x1, 0x1),
                ("ones-mask5", ONES, ONES, 0x5, 0x5),
                ("ones-maskA", ONES, ONES, 0xA, 0xA),
                ("ones-mask0", ONES, ONES, 0x0, 0x0),
            ]
            for name, s1, s2, mask, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, CASE, {2: s1, 3: s2},
                            k={1: 0xF, 2: mask})
                    self.assertEqual(m.k[1], expect)
                    self.assertEqual(m.k[2], mask)
            with self.subTest(mod=mod.__name__, op="mem-k7-maskA"):
                m = run(mod, [0x62, 0xF2, 0x05, 0x0E, 0x27, 0x78, 0x01],
                        {15: S1}, {0: 0x1000}, {0x1010: S2},
                        k={6: 0xA, 7: 0xF})
                self.assertEqual(m.k[7], 0x0)
            with self.subTest(mod=mod.__name__, op="mem-k7-maskF"):
                m = run(mod, [0x62, 0xF2, 0x05, 0x0E, 0x27, 0x78, 0x01],
                        {15: S1}, {0: 0x1000}, {0x1010: S2},
                        k={6: 0xF, 7: 0x0})
                self.assertEqual(m.k[7], 0x5)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0A, 0x27, 0x48, 0xFF],
                        {2: S1}, {0: 0x1000}, {0x0FF0: S2},
                        k={1: 0xF, 2: 0x5})
                self.assertEqual(m.k[1], 0x5)
            with self.subTest(mod=mod.__name__, op="dest-is-writemask"):
                # vptestmd k2{k2}, xmm2, xmm3
                raw = [0x62, 0xF2, 0x6D, 0x0A, 0x27, 0xD3]
                m = run(mod, raw, {2: ONES, 3: ONES}, k={2: 0x5})
                self.assertEqual(m.k[2], 0x5)
                m = run(mod, raw, {2: ONES, 3: ONES}, k={2: 0xA})
                self.assertEqual(m.k[2], 0xA)
            with self.subTest(mod=mod.__name__, op="k0-same-source"):
                # vptestmd k0{k7}, xmm0, xmm0
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0F, 0x27, 0xC0],
                        {0: S1}, k={0: 0xF, 7: 0xF})
                self.assertEqual(m.k[0], 0x7)
            with self.subTest(mod=mod.__name__, op="alias-sources"):
                # vptestmd k1{k2}, xmm2, xmm2
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0A, 0x27, 0xCA],
                        {2: S1}, k={1: 0x0, 2: 0xF})
                self.assertEqual(m.k[1], 0x7)


if __name__ == "__main__":
    unittest.main()
