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


# vpsrlvq xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0xED, 0x8A if z else 0x0A, 0x45, 0xCB]


HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x45, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x52, 0xAD, 0x8F, 0x45, 0xCB]
MEM = [0x62, 0xF2, 0xED, 0x0A, 0x45, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xED, 0x0A, 0x45, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0xED, 0x0A, 0x45, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0xED, 0x0B, 0x45, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0xF5, 0x0A, 0x45, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0x45, 0xC9]  # xmm1{k2}, xmm2, xmm1
W0 = [0x62, 0xF2, 0x6D, 0x0A, 0x45, 0xCB]  # EVEX.W=0 vpsrlvd, separate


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
                                 ("vpsrlvq", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                # W=0 vpsrlvd, unmasked, z without
                # mask, EVEX.b register/memory
                # broadcast, L'L, V'=0 (src1
                # xmm18), pp none/F3/F2, U=0,
                # m-mmmm 00/0F/0F3A, opcode 46/47
                # (vpsravq/vpsllvq), dest17/
                # src2-19, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in (W0,
                            [0x62, 0xF2, 0xED, 0x08, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x45, 0x08],
                            [0x62, 0xF2, 0xED, 0x2A, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4A, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x02, 0x45, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x45, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x45, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x45, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0A, 0x45, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x45, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x45, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x46, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x47, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x45, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x45, 0xCB],
                            [0x62, 0xF6, 0xED, 0x0A, 0x45, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x45, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x45, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest A, src1 S1,
        # count src2 S2, logical shift P
        # (count >= 64 gives zero);
        # a set mask lane gets P, a clear
        # lane merges A or zeroes.
        a = [0xA001A002A003A004, 0xA005A006A007A008]
        s1 = [0x8000000000000001, 0xFFFFFFFFFFFFFFFF]
        s2 = [0, 63]
        p = [0x8000000000000001, 0x0000000000000001]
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
                        (base(), 0x6, [a[0], p[1]]),
                        (base(), 0xFFFF, p)):
                    m = run(mod, raw,
                            {1: pack_qwords(a), 2: pack_qwords(s1),
                             3: pack_qwords(s2)},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), (raw, mask))
                # counts 64 and huge give zero;
                # a mid count shifts logically
                m = run(mod, base(),
                        {1: pack_qwords(a), 2: pack_qwords(s1),
                         3: pack_qwords([64, 0xFFFFFFFFFFFFFFFF])},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(),
                        {1: pack_qwords(a), 2: pack_qwords(s1),
                         3: pack_qwords([64, 0xFFFFFFFFFFFFFFFF])},
                        k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_qwords([0, a[1]]))
                m = run(mod, base(),
                        {1: pack_qwords(a),
                         2: pack_qwords([0x123456789ABCDEF0,
                                         0x8000000000000000]),
                         3: pack_qwords([4, 1])},
                        k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [0x0123456789ABCDEF, 0x4000000000000000]))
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
                # memory count source (all ones,
                # zero), disp8 x16, SIB index
                ff = pack_qwords([0xFFFFFFFFFFFFFFFF] * 2)
                m = run(mod, MEM, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1000: ff}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], 0]))
                m = run(mod, MEM16, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1010: ff}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_qwords([0, a[1]]))
                m = run(mod, MEMNEG, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x0FF0: ff}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_qwords([0, a[1]]))
                m = run(mod, SIB, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {1: 0x1000, 8: 0x10}, {0x1010: ff}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], 0]))
                # alias dest = src1 / src2 (native):
                # sources snapshot read before write
                m = run(mod, ALIAS1,
                        {1: pack_qwords(a), 3: pack_qwords(s2)}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], 1]))
                m = run(mod, ALIAS2,
                        {1: pack_qwords(a), 2: pack_qwords(s1)}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], 0]))


if __name__ == "__main__":
    unittest.main()
