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


# vpsubq xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xED, 0x8A if z else 0x0A, 0xFB, 0xCB]


HIGH = [0x62, 0x51, 0xAD, 0x0F, 0xFB, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0xAD, 0x8F, 0xFB, 0xCB]
MEM = [0x62, 0xF1, 0xED, 0x0A, 0xFB, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0xED, 0x0A, 0xFB, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF1, 0xED, 0x0A, 0xFB, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB1, 0xED, 0x0B, 0xFB, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0xF5, 0x0A, 0xFB, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF1, 0xED, 0x0A, 0xFB, 0xC9]  # xmm1{k2}, xmm2, xmm1
W0 = [0x62, 0xF1, 0x6D, 0x0A, 0xFB, 0xCB]  # EVEX.W=0, native #UD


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
                                 ("vpsubq", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                # W=0, unmasked, z without mask,
                # EVEX.b register/memory
                # (broadcast), L'L, V'=0 (src1
                # xmm18), pp none/F3/F2, U=0,
                # m-mmmm 00/0F38/0F3A, opcode
                # FA/FC, dest17/src2-19,
                # reserved P0 bit, legacy
                # prefix or REX
                for raw in (W0,
                            [0x62, 0xF1, 0xED, 0x08, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x88, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1A, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x1A, 0xFB, 0x08],
                            [0x62, 0xF1, 0xED, 0x2A, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x4A, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x6A, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x02, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0A, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xE9, 0x0A, 0xFB, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0xFB, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0xFB, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0xFB, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0xFA, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0xFC, 0xCB],
                            [0x62, 0xE1, 0xED, 0x0A, 0xFB, 0xCB],
                            [0x62, 0xB1, 0xED, 0x0A, 0xFB, 0xCB],
                            [0x62, 0xF5, 0xED, 0x0A, 0xFB, 0xCB],
                            [0x66, 0x62, 0xF1, 0xED, 0x0A, 0xFB, 0xCB],
                            [0x48, 0x62, 0xF1, 0xED, 0x0A, 0xFB, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest A, src1 S1,
        # src2 S2, wrapping difference P;
        # a set mask lane gets P, a clear
        # lane merges A or zeroes.
        a = [0x0123456789ABCDEF, 0xFEDCBA9876543210]
        s1 = [0x0000000000000000, 0x8000000000000001]
        s2 = [0x0000000000000001, 0xFFFFFFFFFFFFFFFF]
        p = [0xFFFFFFFFFFFFFFFF, 0x8000000000000002]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 4, 5, 6, 7,
                             0xFFFF, 0xFFFC, 0x10000,
                             0xFFFFFFFF):
                    for raw, clear in ((base(), a), (base(z=1), [0, 0])):
                        want = [p[i] if (mask >> i) & 1 else clear[i]
                                for i in range(2)]
                        m = run(mod, raw,
                                {1: pack_qwords(a), 2: pack_qwords(s1),
                                 3: pack_qwords(s2)},
                                k={2: mask})
                        self.assertEqual(m.xmm[1], pack_qwords(want),
                                         (raw, mask))
                m = run(mod, HIGH,
                        {9: pack_qwords(a), 10: pack_qwords(s1),
                         11: pack_qwords(s2)},
                        k={7: 0x5555})
                self.assertEqual(m.xmm[9], pack_qwords([p[0], a[1]]))
                m = run(mod, HIGH_Z,
                        {9: pack_qwords(a), 10: pack_qwords(s1),
                         11: pack_qwords(s2)},
                        k={7: 0x5555})
                self.assertEqual(m.xmm[9], pack_qwords([p[0], 0]))
                # memory second source, disp8 x16,
                # SIB index (native vectors)
                m = run(mod, MEM, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1000: pack_qwords(s2)}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], pack_qwords(p))
                want16 = [0xDDDDDDDDDDDDDDDE, 0x5DDDDDDDDDDDDDDF]
                m = run(mod, MEM16, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000},
                        {0x1010: pack_qwords([0x2222222222222222] * 2)},
                        k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], pack_qwords(want16))
                wantneg = [0xEEEEEEEEEEEEEEEF, 0x6EEEEEEEEEEEEEF0]
                m = run(mod, MEMNEG, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000},
                        {0x0FF0: pack_qwords([0x1111111111111111] * 2)},
                        k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], pack_qwords(wantneg))
                m = run(mod, SIB, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_qwords([0x2222222222222222] * 2)},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], pack_qwords(want16))
                # alias dest = src1 / src2 (native):
                # sources snapshot read before write
                m = run(mod, ALIAS1,
                        {1: pack_qwords(a), 3: pack_qwords(s2)}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [0x0123456789ABCDEE, 0xFEDCBA9876543211]))
                m = run(mod, ALIAS2,
                        {1: pack_qwords(a), 2: pack_qwords(s1)}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[1], pack_qwords(
                    [0xFEDCBA9876543211, 0x8123456789ABCDF1]))


if __name__ == "__main__":
    unittest.main()
