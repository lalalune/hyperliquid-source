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


# vptestmq k1{k2}, xmm2, xmm3
CASE = [0x62, 0xF2, 0xED, 0x0A, 0x27, 0xCB]


def packq(lanes):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(lanes))


S1 = packq([0x0000000000000001, 0x8000000000000000])
S2 = packq([0x0000000000000001, 0x0000000000000001])
ONES = packq([1, 1])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vptestmq", ("k", 1), ("x", 3),
                                  2 | (2 << 8), 6))
                # vptestmq k7{k6}, xmm15, [rax+16]
                row = dec(mod, [0x62, 0xF2, 0x85, 0x0E, 0x27, 0x78, 0x01])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vptestmq", ("k", 7), "m", 16,
                                  15 | (6 << 8), 7))
                # vptestmq k1{k2}, xmm2, [rax-16]
                row = dec(mod, [0x62, 0xF2, 0xED, 0x0A, 0x27, 0x48, 0xFF])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4], row.cc),
                                 ("vptestmq", ("k", 1), "m", -16,
                                  2 | (2 << 8)))
                # vptestmq k0{k7}, xmm0, xmm0
                row = dec(mod, [0x62, 0xF2, 0xFD, 0x0F, 0x27, 0xC0])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 0), ("x", 0), 0 | (7 << 8)))
                # vptestmq k1{k2}, xmm2, xmm11
                row = dec(mod, [0x62, 0xD2, 0xED, 0x0A, 0x27, 0xCB])
                self.assertEqual(row.b, ("x", 11))
                # aaa=0 unmasked, z=1 (+aaa=0),
                # 256/512-bit, broadcast b=1
                # (reg and mem), V' cleared
                # (first source xmm18), W=0
                # vptestmd, pp=F3 vptestnmq,
                # pp none/F2, U=0, wrong mm
                # (0F/0F3A/none), opcode 26
                # vptestmw, R or R' cleared,
                # second source xmm19/xmm27.
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x8A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x27, 0x48, 0x04],
                            [0x62, 0xF2, 0xED, 0x02, 0x27, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x26, 0xCB],
                            [0x62, 0x72, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x27, 0xCB],
                            [0x62, 0x92, 0xED, 0x0A, 0x27, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: S1/S2 AND is
            # nonzero in lane 0 only
            # (result 0x1); ONES/ONES gives
            # 0x3.  Destination k1 starts
            # at 0xF unless noted; old
            # destination never merges.
            cases = [
                ("mask3", S1, S2, 0x3, 0x1),
                ("mask2", S1, S2, 0x2, 0x0),
                ("mask0", S1, S2, 0x0, 0x0),
                ("mask-ffff", S1, S2, 0xFFFF, 0x1),
                ("mask1", S1, S2, 0x1, 0x1),
                ("ones-mask2", ONES, ONES, 0x2, 0x2),
                ("ones-mask1", ONES, ONES, 0x1, 0x1),
                ("ones-mask0", ONES, ONES, 0x0, 0x0),
            ]
            for name, s1, s2, mask, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, CASE, {2: s1, 3: s2},
                            k={1: 0xF, 2: mask})
                    self.assertEqual(m.k[1], expect)
                    self.assertEqual(m.k[2], mask)
            with self.subTest(mod=mod.__name__, op="mem-k7-mask2"):
                m = run(mod, [0x62, 0xF2, 0x85, 0x0E, 0x27, 0x78, 0x01],
                        {15: S1}, {0: 0x1000}, {0x1010: S2},
                        k={6: 0x2, 7: 0xF})
                self.assertEqual(m.k[7], 0x0)
            with self.subTest(mod=mod.__name__, op="mem-k7-mask3"):
                m = run(mod, [0x62, 0xF2, 0x85, 0x0E, 0x27, 0x78, 0x01],
                        {15: S1}, {0: 0x1000}, {0x1010: S2},
                        k={6: 0x3, 7: 0x0})
                self.assertEqual(m.k[7], 0x1)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x0A, 0x27, 0x48, 0xFF],
                        {2: S1}, {0: 0x1000}, {0x0FF0: S2},
                        k={1: 0xF, 2: 0x3})
                self.assertEqual(m.k[1], 0x1)
            with self.subTest(mod=mod.__name__, op="dest-is-writemask"):
                # vptestmq k2{k2}, xmm2, xmm3
                raw = [0x62, 0xF2, 0xED, 0x0A, 0x27, 0xD3]
                m = run(mod, raw, {2: ONES, 3: ONES}, k={2: 0x2})
                self.assertEqual(m.k[2], 0x2)
                m = run(mod, raw, {2: ONES, 3: ONES}, k={2: 0x1})
                self.assertEqual(m.k[2], 0x1)
            with self.subTest(mod=mod.__name__, op="k0-same-source"):
                # vptestmq k0{k7}, xmm0, xmm0
                m = run(mod, [0x62, 0xF2, 0xFD, 0x0F, 0x27, 0xC0],
                        {0: S1}, k={0: 0xF, 7: 0x3})
                self.assertEqual(m.k[0], 0x3)
            with self.subTest(mod=mod.__name__, op="alias-sources"):
                # vptestmq k1{k2}, xmm2, xmm2
                m = run(mod, [0x62, 0xF2, 0xED, 0x0A, 0x27, 0xCA],
                        {2: S1}, k={1: 0x0, 2: 0xF})
                self.assertEqual(m.k[1], 0x3)


if __name__ == "__main__":
    unittest.main()
