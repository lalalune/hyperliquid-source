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
    machine.k = [0xFFFF] * 8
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


# vpminud xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x3B, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x3B, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x52, 0x2D, 0x8F, 0x3B, 0xCB]
MEM = [0x62, 0xF2, 0x6D, 0x0A, 0x3B, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0x6D, 0x0A, 0x3B, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0x6D, 0x0A, 0x3B, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0x6D, 0x0B, 0x3B, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0x75, 0x0A, 0x3B, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0x6D, 0x0A, 0x3B, 0xC9]  # xmm1{k2}, xmm2, xmm1
W1 = [0x62, 0xF2, 0xED, 0x0A, 0x3B, 0xCB]  # EVEX.W=1, separate native variant
BCAST = [0x62, 0xF2, 0x6D, 0x1A, 0x3B, 0x08]  # EVEX.b mem dword broadcast, separate variant


def pack_dwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFF) << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpminud", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                for raw in (W1, BCAST,
                            [0x62, 0xF2, 0x6D, 0x08, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2A, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4A, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0x3B, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x3B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x3B, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x3A, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x3B, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x3B, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x0A, 0x3B, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x3B, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x3B, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest dwords a,
        # sources s1/s2, unsigned dword
        # minimum p = min(s1, s2) per lane.
        a = [0xA3A2A1A0, 0xA7A6A5A4, 0xABAAA9A8, 0xAFAEADAC]
        s1 = [0x80000000, 0xFFFFFFFF, 0x00000001, 0x7FFFFFFF]
        s2 = [0x7FFFFFFF, 0x80000000, 0x00000000, 0xFFFFFFFF]
        p = [min(x, y) for x, y in zip(s1, s2)]
        self.assertEqual(pack_dwords(p),
                         0x7FFFFFFF00000000 << 64 | 0x800000007FFFFFFF)
        s1b = [0x12345678, 0xDEADBEEF, 0x00000005, 0xFFFFFFFE]
        s2b = [0x12345677, 0xDEADBEF0, 0x00000006, 0xFFFFFFFF]
        pb = [min(x, y) for x, y in zip(s1b, s2b)]
        self.assertEqual(pack_dwords(pb),
                         0xFFFFFFFE00000005 << 64 | 0xDEADBEEF12345677)
        pm = [min(x, 0x0A0A0A0A) for x in s1]
        self.assertEqual(pack_dwords(pm),
                         0x0A0A0A0A00000001 << 64 | 0x0A0A0A0A0A0A0A0A)
        def select(mask, zero):
            return [p[i] if (mask >> i) & 1 else (0 if zero else a[i])
                    for i in range(4)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 8, 0xF, 5, 0xA, 3, 0xC):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_dwords(a), 2: pack_dwords(s1),
                                 3: pack_dwords(s2)}, k={2: mask})
                        self.assertEqual(m.xmm[1],
                                         pack_dwords(select(mask, z)), (mask, z))
                # mask bits above lane 3 ignored
                m = run(mod, base(), {1: pack_dwords(a), 2: pack_dwords(s1),
                                      3: pack_dwords(s2)}, k={2: 0x10})
                self.assertEqual(m.xmm[1], pack_dwords(a))
                m = run(mod, base(), {1: pack_dwords(a), 2: pack_dwords(s1),
                                      3: pack_dwords(s2)}, k={2: 0x1F})
                self.assertEqual(m.xmm[1], pack_dwords(p))
                m = run(mod, base(), {1: pack_dwords(a), 2: pack_dwords(s1b),
                                      3: pack_dwords(s2b)}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(pb))
                m = run(mod, HIGH, {9: pack_dwords(a), 10: pack_dwords(s1),
                                    11: pack_dwords(s2)}, k={7: 0xC})
                self.assertEqual(m.xmm[9], pack_dwords(select(0xC, 0)))
                m = run(mod, HIGH_Z, {9: pack_dwords(a), 10: pack_dwords(s1),
                                      11: pack_dwords(s2)}, k={7: 0xC})
                self.assertEqual(m.xmm[9], pack_dwords(select(0xC, 1)))
                ff = pack_dwords([0x0A0A0A0A] * 4)
                m = run(mod, MEM, {1: pack_dwords(a), 2: pack_dwords(s1)},
                        {0: 0x1000}, {0x1000: ff}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(pm))
                # disp8 probes: dword 0x10 at +16, dword 0x20 at -16
                m = run(mod, MEM16, {1: pack_dwords(a), 2: pack_dwords(s1)},
                        {0: 0x1000}, {0x1010: pack_dwords([0x10, 0, 0, 0])},
                        k={2: 1})
                want = a[:]; want[0] = 0x10
                self.assertEqual(m.xmm[1], pack_dwords(want))
                m = run(mod, MEMNEG, {1: pack_dwords(a), 2: pack_dwords(s1)},
                        {0: 0x1000}, {0x0FF0: pack_dwords([0x20, 0, 0, 0])},
                        k={2: 1})
                want = a[:]; want[0] = 0x20
                self.assertEqual(m.xmm[1], pack_dwords(want))
                m = run(mod, SIB, {1: pack_dwords(a), 2: pack_dwords(s1)},
                        {1: 0x1000, 8: 0x10}, {0x1010: ff}, k={3: 0xC})
                want = a[:2] + pm[2:]
                self.assertEqual(m.xmm[1], pack_dwords(want))
                m = run(mod, ALIAS1, {1: pack_dwords(a), 3: pack_dwords(s2)},
                        k={2: 0xF})
                want = [min(x, y) for x, y in zip(a, s2)]
                self.assertEqual(pack_dwords(want),
                                 0xAFAEADAC00000000 << 64 | 0x800000007FFFFFFF)
                self.assertEqual(m.xmm[1], pack_dwords(want))
                m = run(mod, ALIAS2, {1: pack_dwords(a), 2: pack_dwords(s1)},
                        k={2: 0xF})
                want = [min(x, y) for x, y in zip(s1, a)]
                self.assertEqual(pack_dwords(want),
                                 0x7FFFFFFF00000001 << 64 | 0xA7A6A5A480000000)
                self.assertEqual(m.xmm[1], pack_dwords(want))


if __name__ == "__main__":
    unittest.main()
