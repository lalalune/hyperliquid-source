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


# vpconflictq xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0xFD, 0x8A if z else 0x0A, 0xC4, 0xCB]


HIGH = [0x62, 0x52, 0xFD, 0x0F, 0xC4, 0xCB]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x52, 0xFD, 0x8F, 0xC4, 0xCB]
MEM = [0x62, 0xF2, 0xFD, 0x0A, 0xC4, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF2, 0xFD, 0x0A, 0xC4, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0xFD, 0x0A, 0xC4, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0xFD, 0x0B, 0xC4, 0x0C, 0x01]  # xmm1{k3}, [rcx+r8]
ALIAS = [0x62, 0xF2, 0xFD, 0x0A, 0xC4, 0xC9]  # xmm1{k2}, xmm1
W0 = [0x62, 0xF2, 0x7D, 0x0A, 0xC4, 0xCB]  # EVEX.W=0 vpconflictd, separate


def pack_qwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFFFFFFFFFF) << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpconflictq", ("x", 1), ("x", 3), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 3 << 12))
                for raw in (W0,
                            [0x62, 0xF2, 0xFD, 0x08, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x88, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x1A, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x1A, 0xC4, 0x08],
                            [0x62, 0xF2, 0xFD, 0x2A, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x4A, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x6A, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x02, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFC, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xF9, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xF0, 0xFD, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0xC5, 0xCB],
                            [0x62, 0xE2, 0xFD, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xB2, 0xFD, 0x0A, 0xC4, 0xCB],
                            [0x62, 0xF6, 0xFD, 0x0A, 0xC4, 0xCB],
                            [0x66, 0x62, 0xF2, 0xFD, 0x0A, 0xC4, 0xCB],
                            [0x48, 0x62, 0xF2, 0xFD, 0x0A, 0xC4, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest qwords a, source
        # s, conflict bits p[i] = bitmask of j < i
        # with s[j] == s[i].
        a = [0xA0A0A0A0A0A0A0A0, 0xA1A1A1A1A1A1A1A1]
        s = [10, 10]
        p = [0, 1]
        s2 = [10, 20]
        p2 = [0, 0]
        s4 = [0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF]
        p4 = [0, 1]
        def select(mask, zero):
            return [p[i] if (mask >> i) & 1 else (0 if zero else a[i])
                    for i in range(2)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3):
                    for z in (0, 1):
                        m = run(mod, base(z=z),
                                {1: pack_qwords(a), 3: pack_qwords(s)},
                                k={2: mask})
                        self.assertEqual(m.xmm[1],
                                         pack_qwords(select(mask, z)), (mask, z))
                # mask bits above lane 1 ignored
                m = run(mod, base(), {1: pack_qwords(a), 3: pack_qwords(s)},
                        k={2: 0x4})
                self.assertEqual(m.xmm[1], pack_qwords(a))
                m = run(mod, base(), {1: pack_qwords(a), 3: pack_qwords(s)},
                        k={2: 0x7})
                self.assertEqual(m.xmm[1], pack_qwords(p))
                m = run(mod, base(), {1: pack_qwords(a), 3: pack_qwords(s2)},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(p2))
                m = run(mod, base(), {1: pack_qwords(a), 3: pack_qwords(s4)},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(p4))
                m = run(mod, base(), {1: pack_qwords(a), 3: pack_qwords([0, 0])},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(p))
                m = run(mod, HIGH, {9: pack_qwords(a), 11: pack_qwords(s)},
                        k={7: 2})
                self.assertEqual(m.xmm[9], pack_qwords(select(2, 0)))
                m = run(mod, HIGH_Z, {9: pack_qwords(a), 11: pack_qwords(s)},
                        k={7: 2})
                self.assertEqual(m.xmm[9], pack_qwords(select(2, 1)))
                ff = pack_qwords([42, 42])
                m = run(mod, MEM, {1: pack_qwords(a)},
                        {0: 0x1000}, {0x1000: ff}, k={2: 2})
                want = a[:]; want[1] = 1
                self.assertEqual(m.xmm[1], pack_qwords(want))
                # native disp8 probes: s at +16, [5,5] at -16
                m = run(mod, MEM16, {1: pack_qwords(a)},
                        {0: 0x1000}, {0x1010: pack_qwords(s)}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(p))
                m = run(mod, MEMNEG, {1: pack_qwords(a)},
                        {0: 0x1000}, {0x0FF0: pack_qwords([5, 5])},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords([0, 1]))
                m = run(mod, SIB, {1: pack_qwords(a)},
                        {1: 0x1000, 8: 0x10}, {0x1010: ff}, k={3: 2})
                want = a[:]; want[1] = 1
                self.assertEqual(m.xmm[1], pack_qwords(want))
                # destination aliasing the source uses the snapshot
                m = run(mod, ALIAS, {1: pack_qwords([10, 10])},
                        k={2: 2})
                self.assertEqual(m.xmm[1], pack_qwords([10, 1]))
                m = run(mod, ALIAS, {1: pack_qwords([10, 10])},
                        k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords([0, 1]))


if __name__ == "__main__":
    unittest.main()
