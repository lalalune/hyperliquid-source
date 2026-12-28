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


# vpblendmq xmm1{k2}, xmm2, xmm3 (merging, z=0)
BASE = [0x62, 0xF2, 0xED, 0x0A, 0x64, 0xCB]
HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x64, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF2, 0xED, 0x0A, 0x64, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xED, 0x0A, 0x64, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0xED, 0x0A, 0x64, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0xED, 0x0B, 0x64, 0x0C, 0x01]  # xmm1{k3}, xmm2, [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0xF5, 0x0A, 0x64, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0x64, 0xC9]  # xmm1{k2}, xmm2, xmm1


def pack_qwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFFFFFFFFFFFFFF) << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpblendmq", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                # W=0 vpblendmd, unmasked, z=1
                # zeroing, z without mask,
                # EVEX.b register/memory, L'L,
                # V'=0 (src1 xmm18), pp
                # none/F3/F2, U=0, m-mmmm
                # 00/0F/0F3A, opcode 65/66,
                # dest17/src2-19, reserved P0
                # bit, legacy prefix or REX
                for raw in ([0x62, 0xF2, 0x6D, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x8A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x64, 0x08],
                            [0x62, 0xF2, 0xED, 0x2A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x02, 0x64, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x65, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x66, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x64, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x64, 0xCB],
                            [0x62, 0xF6, 0xED, 0x0A, 0x64, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x64, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x64, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest A (never
        # read), src1 S1, src2 S2; a set
        # mask lane gets S2, a clear lane
        # gets S1.
        a = [0xA000000000000001, 0xA000000000000002]
        s1 = [0x1111111111111111, 0x2222222222222222]
        s2 = [0x3333333333333333, 0x4444444444444444]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 1, 2, 3, 4, 5, 0xFFFFFFFF):
                    want = [s2[i] if (mask >> i) & 1 else s1[i]
                            for i in range(2)]
                    m = run(mod, BASE,
                            {1: pack_qwords(a), 2: pack_qwords(s1),
                             3: pack_qwords(s2)},
                            k={2: mask})
                    self.assertEqual(m.xmm[1], pack_qwords(want), mask)
                m = run(mod, HIGH,
                        {9: pack_qwords(a), 10: pack_qwords(s1),
                         11: pack_qwords(s2)},
                        k={7: 1})
                self.assertEqual(m.xmm[9], pack_qwords([s2[0], s1[1]]))
                m = run(mod, HIGH,
                        {9: pack_qwords(a), 10: pack_qwords(s1),
                         11: pack_qwords(s2)},
                        k={7: 2})
                self.assertEqual(m.xmm[9], pack_qwords([s1[0], s2[1]]))
                # memory second source, disp8 x16,
                # SIB index (native vectors)
                m = run(mod, MEM, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1000: pack_qwords(s2)}, k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords(s2))
                m = run(mod, MEM, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1000: pack_qwords(s2)}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_qwords([s2[0], s1[1]]))
                mem16 = [0x5555555555555555, 0x6666666666666666]
                m = run(mod, MEM16, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1010: pack_qwords(mem16)},
                        k={2: 3})
                self.assertEqual(m.xmm[1], pack_qwords(mem16))
                m = run(mod, MEM16, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000}, {0x1010: pack_qwords(mem16)},
                        k={2: 2})
                self.assertEqual(m.xmm[1], pack_qwords([s1[0], mem16[1]]))
                m = run(mod, MEMNEG, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {0: 0x1000},
                        {0x0FF0: pack_qwords([0x1111111111111111] * 2)},
                        k={2: 3})
                self.assertEqual(m.xmm[1],
                                 pack_qwords([0x1111111111111111] * 2))
                m = run(mod, SIB, {1: pack_qwords(a), 2: pack_qwords(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_qwords(mem16)}, k={3: 3})
                self.assertEqual(m.xmm[1], pack_qwords(mem16))
                # alias dest = src1 / src2 (native):
                # sources snapshot read before write
                m = run(mod, ALIAS1,
                        {1: pack_qwords(a), 3: pack_qwords(s2)}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_qwords([s2[0], a[1]]))
                m = run(mod, ALIAS1,
                        {1: pack_qwords(a), 3: pack_qwords(s2)}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], s2[1]]))
                m = run(mod, ALIAS2,
                        {1: pack_qwords(a), 2: pack_qwords(s1)}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_qwords([a[0], s1[1]]))
                m = run(mod, ALIAS2,
                        {1: pack_qwords(a), 2: pack_qwords(s1)}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_qwords([s1[0], a[1]]))


if __name__ == "__main__":
    unittest.main()
