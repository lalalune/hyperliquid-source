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


# vpmuludq xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xED, 0x8A if z else 0x0A, 0xF4, 0xCB]


HIGH = [0x62, 0x51, 0xAD, 0x0F, 0xF4, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0xAD, 0x8F, 0xF4, 0xCB]
MEM = [0x62, 0xF1, 0xED, 0x0A, 0xF4, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0xED, 0x0A, 0xF4, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0xED, 0x0A, 0xF4, 0x48, 0xFF]  # [rax-16]
BCAST = [0x62, 0xF1, 0xED, 0x1A, 0xF4, 0x08]  # xmm1{k2}, xmm2, qword [rax]{1to2}
BCAST_Z = [0x62, 0xF1, 0xED, 0x9A, 0xF4, 0x08]
BCAST16 = [0x62, 0xF1, 0xED, 0x1A, 0xF4, 0x48, 0x02]  # [rax+16]{1to2}, disp8=2 scaled by 8
BCASTNEG = [0x62, 0xF1, 0xED, 0x1A, 0xF4, 0x48, 0xFF]  # [rax-8]{1to2}
SIB = [0x62, 0xB1, 0xED, 0x0B, 0xF4, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0xF5, 0x0A, 0xF4, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0xED, 0x0A, 0xF4, 0xC9]  # xmm1{k2}, xmm2, xmm1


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
                                 ("vpmuludq", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                row = dec(mod, BCAST)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | 1 << 4 | 2 << 12))
                row = dec(mod, BCAST16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, BCASTNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -8, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # unmasked, z without mask, EVEX.b
                # register, L'L, V'=0 (src1
                # xmm18), pp none/F3/F2, U=0,
                # m-mmmm 00/0F38/0F3A, opcode F5,
                # W=0, dest17/src2-19, reserved
                # P0 bit, legacy prefix or REX
                # before EVEX
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x88, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1A, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x2A, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x4A, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x6A, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x02, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xE9, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xE1, 0xED, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xB1, 0xED, 0x0A, 0xF4, 0xCB],
                            [0x62, 0xF5, 0xED, 0x0A, 0xF4, 0xCB],
                            [0x66, 0x62, 0xF1, 0xED, 0x0A, 0xF4, 0xCB],
                            [0x48, 0x62, 0xF1, 0xED, 0x0A, 0xF4, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest A, src1 S1,
        # src2 S2 (even dwords multiply
        # unsigned to qword product P, odd
        # dwords ignored); a set mask lane
        # gets P, a clear lane merges A or
        # zeroes. Memory source M, broadcast
        # of M low qword gives PB.
        a = [0xDEADBEEF12345678, 0x0123456789ABCDEF]
        s1 = [0x11111111FFFFFFFF, 0x2222222280000000]
        s2 = [0x33333333FFFFFFFF, 0x4444444400000002]
        p = [0xFFFFFFFE00000001, 0x0000000100000000]
        memv = [0x5555555500000003, 0x66666666FFFFFFFE]
        pm = [0x00000002FFFFFFFD, 0x7FFFFFFF00000000]
        pb = [0x00000002FFFFFFFD, 0x0000000180000000]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0x3, p),
                        (base(z=1), 0x3, p),
                        (base(), 0, a),
                        (base(z=1), 0, [0, 0]),
                        (base(), 0x1, [p[0], a[1]]),
                        (base(z=1), 0x1, [p[0], 0]),
                        (base(), 0x2, [a[0], p[1]]),
                        (base(z=1), 0x2, [0, p[1]]),
                        # mask bits above lane 1 ignored
                        (base(), 0x4, a),
                        (base(z=1), 0x4, [0, 0]),
                        (base(), 0x5, [p[0], a[1]]),
                        (base(), 0xFF, p),
                        (base(), 0xFFFF, p)):
                    m = run(mod, raw,
                            {1: pack_qwords(a), 2: pack_qwords(s1),
                             3: pack_qwords(s2)},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), (raw, mask))
                m = run(mod, HIGH,
                        {9: pack_qwords(a), 10: pack_qwords(s1),
                         11: pack_qwords(s2)},
                        k={7: 0x2})
                self.assertEqual(m.xmm[9], pack_qwords([a[0], p[1]]))
                m = run(mod, HIGH_Z,
                        {9: pack_qwords(a), 10: pack_qwords(s1),
                         11: pack_qwords(s2)},
                        k={7: 0x2})
                self.assertEqual(m.xmm[9], pack_qwords([0, p[1]]))
                # memory second source, disp8
                # scaled by 16, SIB index
                mv = pack_qwords(memv)
                m = run(mod, MEM, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1000: mv}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], pm[1]]))
                m = run(mod, MEM16, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1010: mv}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_qwords([pm[0], a[1]]))
                m = run(mod, MEMNEG, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x0FF0: mv}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_qwords([pm[0], a[1]]))
                m = run(mod, SIB, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {1: 0x1000, 8: 0x10}, {0x1010: mv}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], pm[1]]))
                # mem64 broadcast {1to2}, disp8
                # scaled by 8
                m = run(mod, BCAST, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1000: mv}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(pb))
                m = run(mod, BCAST_Z, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1000: mv}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([0, pb[1]]))
                m = run(mod, BCAST16, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1010: mv}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(pb))
                m = run(mod, BCASTNEG, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000},
                        {0x0FF8: pack_qwords([memv[1], 0])}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [0xFFFFFFFD00000002, 0x7FFFFFFF00000000]))
                # alias dest = src1 / src2 (native):
                # sources snapshot read before write
                m = run(mod, ALIAS1,
                        {1: pack_qwords(a), 3: pack_qwords(s2)}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [a[0], 0x0000000113579BDE]))
                m = run(mod, ALIAS2,
                        {1: pack_qwords(a), 2: pack_qwords(s1)}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [a[0], 0x44D5E6F780000000]))


if __name__ == "__main__":
    unittest.main()
