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


# vpmultishiftqb xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0xED, 0x8A if z else 0x0A, 0x83, 0xCB]


HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x83, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x52, 0xAD, 0x8F, 0x83, 0xCB]
MEM = [0x62, 0xF2, 0xED, 0x0A, 0x83, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xED, 0x0A, 0x83, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0xED, 0x0A, 0x83, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0xED, 0x0B, 0x83, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0xF5, 0x0A, 0x83, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0x83, 0xC9]  # xmm1{k2}, xmm2, xmm1
W0 = [0x62, 0xF2, 0x6D, 0x0A, 0x83, 0xCB]  # EVEX.W=0, native #UD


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
                                 ("vpmultishiftqb", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                # W=0 (#UD), unmasked, z without
                # mask, EVEX.b register/memory
                # (broadcast separate), L'L,
                # V'=0 (src1 xmm18), pp
                # none/F3/F2, U=0, m-mmmm
                # 00/0F/0F3A, opcode 82,
                # dest17/src2-19, reserved P0
                # bit, legacy prefix or REX
                for raw in (W0,
                            [0x62, 0xF2, 0xED, 0x08, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x83, 0x08],
                            [0x62, 0xF2, 0xED, 0x2A, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4A, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x02, 0x83, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x83, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x83, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x83, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0A, 0x83, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x83, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x83, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x83, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x82, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x83, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x83, 0xCB],
                            [0x62, 0xF6, 0xED, 0x0A, 0x83, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x83, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x83, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest bytes
        # a0..af, src1 shift bytes (only
        # low 6 bits count), src2 qwords
        # 0123456789abcdef /
        # fedcba9876543210 (hex), result
        # bytes P wrapping around each
        # qword; a set mask byte gets P, a
        # clear byte merges old or zeroes.
        old_b = list(range(0xA0, 0xB0))
        p_b = [0xEF, 0xF7, 0x9B, 0xCD, 0x01, 0xF0,
               0xDE, 0xEF, 0x21, 0x10, 0x21, 0x43,
               0x98, 0x4C, 0x43, 0x08]
        a = [0xA3A2A1A0, 0xA7A6A5A4,
             0xABAAA9A8, 0xAFAEADAC]
        s1 = [0x08070100, 0x403F3C38,
              0x0C0480FF, 0x413E2120]
        s2 = [0x89ABCDEF, 0x01234567,
              0x76543210, 0xFEDCBA98]
        p = [0xCD9BF7EF, 0xEFDEF001,
             0x43211021, 0x08434C98]

        def pb(bs):
            return sum(b << (8 * i)
                       for i, b in enumerate(bs))

        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 0xFFFF, 0x0001, 0x8000,
                             0xAAAA, 0x1234, 0x10000,
                             0x1FFFF, 0xFFFFFFFF):
                    for raw, clear in ((base(), old_b),
                                       (base(z=1), [0] * 16)):
                        want = [p_b[i] if (mask >> i) & 1
                                else clear[i]
                                for i in range(16)]
                        m = run(mod, raw,
                                {1: pack_dwords(a),
                                 2: pack_dwords(s1),
                                 3: pack_dwords(s2)},
                                k={2: mask})
                        self.assertEqual(m.xmm[1], pb(want),
                                         (raw, mask))
                m = run(mod, HIGH,
                        {9: pack_dwords(a),
                         10: pack_dwords(s1),
                         11: pack_dwords(s2)},
                        k={7: 0xAAAA})
                self.assertEqual(m.xmm[9], pb(
                    [p_b[i] if i % 2 else old_b[i]
                     for i in range(16)]))
                m = run(mod, HIGH_Z,
                        {9: pack_dwords(a),
                         10: pack_dwords(s1),
                         11: pack_dwords(s2)},
                        k={7: 0xAAAA})
                self.assertEqual(m.xmm[9], pb(
                    [p_b[i] if i % 2 else 0
                     for i in range(16)]))
                # memory second source, disp8
                # x16, SIB index (native vectors)
                m = run(mod, MEM,
                        {1: pack_dwords(a),
                         2: pack_dwords(s1)},
                        {0: 0x1000},
                        {0x1000: pack_dwords(s2)},
                        k={2: 0xFFFF})
                self.assertEqual(m.xmm[1],
                                 pack_dwords(p))
                want16 = [0x22441122, 0x22442222,
                          0x22222244, 0x11881122]
                m = run(mod, MEM16,
                        {1: pack_dwords(a),
                         2: pack_dwords(s1)},
                        {0: 0x1000},
                        {0x1010: pack_dwords(
                            [0x22222222] * 4)},
                        k={2: 0xFFFF})
                self.assertEqual(m.xmm[1],
                                 pack_dwords(want16))
                wantneg = [0x11228811, 0x11221111,
                           0x11111122, 0x88448811]
                m = run(mod, MEMNEG,
                        {1: pack_dwords(a),
                         2: pack_dwords(s1)},
                        {0: 0x1000},
                        {0x0FF0: pack_dwords(
                            [0x11111111] * 4)},
                        k={2: 0xFFFF})
                self.assertEqual(m.xmm[1],
                                 pack_dwords(wantneg))
                m = run(mod, SIB,
                        {1: pack_dwords(a),
                         2: pack_dwords(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_dwords(
                            [0x22222222] * 4)},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1],
                                 pack_dwords(want16))
                # alias dest = src1 / src2
                # (native): sources snapshot
                # read before write
                m = run(mod, ALIAS1,
                        {1: pack_dwords(s1),
                         3: pack_dwords(s2)},
                        k={2: 0xFFFF})
                self.assertEqual(m.xmm[1],
                                 pack_dwords(p))
                m = run(mod, ALIAS2,
                        {1: pack_dwords(s2),
                         2: pack_dwords(s1)},
                        k={2: 0xFFFF})
                self.assertEqual(m.xmm[1],
                                 pack_dwords(p))


if __name__ == "__main__":
    unittest.main()
