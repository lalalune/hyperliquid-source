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


# vpcmpuq k1{k2}, xmm2, xmm3, imm8
def base(imm=0):
    return [0x62, 0xF3, 0xED, 0x0A, 0x1E, 0xCB, imm]


HIGH = [0x62, 0xD3, 0xAD, 0x0E, 0x1E, 0xFB, 0x02]  # k7{k6}, xmm10, xmm11, 2
MEM = [0x62, 0xF3, 0xED, 0x0A, 0x1E, 0x08, 0x01]  # k1{k2}, xmm2, [rax], 1
MEM16 = [0x62, 0xF3, 0xED, 0x0A, 0x1E, 0x48, 0x01, 0x02]  # [rax+16], disp8=1 scaled by 16, imm 2
MEMNEG = [0x62, 0xF3, 0xED, 0x0A, 0x1E, 0x48, 0xFF, 0x00]  # [rax-16], imm 0
SIB = [0x62, 0xB3, 0xED, 0x0B, 0x1E, 0x0C, 0x01, 0x00]  # k1{k3}, xmm2, [rcx+r8], 0
ALIAS = [0x62, 0xF3, 0xED, 0x09, 0x1E, 0xCB, 0x00]  # k1{k1}, xmm2, xmm3, 0
W0 = [0x62, 0xF3, 0x6D, 0x0A, 0x1E, 0xCB, 0x00]  # EVEX.W=0, separate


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
                                 ("vpcmpuq", ("k", 1), ("x", 3), 2 | 2 << 12, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("x", 11),
                                  10 | 2 << 4 | 6 << 12))
                # upper imm8 bits ignored
                row = dec(mod, base(0xF8))
                self.assertEqual(row.cc, 2 | 2 << 12)
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 0, None, 1, 0, False), 2 | 1 << 4 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 8))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # W=0, unmasked, z=1,
                # EVEX.b register/memory
                # (broadcast separate), L'L,
                # V'=0 (src1 xmm18), pp
                # none/F3/F2, U=0, m-mmmm
                # 00/0F/0F38, opcode 1F,
                # k-dest R/R', src2 high,
                # reserved P0 bit, legacy
                # prefix or REX
                for raw in (W0,
                            [0x62, 0xF3, 0xED, 0x08, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x8A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x1A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x1A, 0x1E, 0x08, 0x00],
                            [0x62, 0xF3, 0xED, 0x2A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x4A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x6A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x02, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xEC, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xE9, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF0, 0xED, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF1, 0xED, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF2, 0xED, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x0A, 0x1F, 0xCB, 0x00],
                            [0x62, 0x73, 0xED, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xE3, 0xED, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xB3, 0xED, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x62, 0xFB, 0xED, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x1E, 0xCB, 0x00],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x1E, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: unsigned qword
        # lanes src1 [0, 2**64-1], src2
        # [0, 1] (lane 1 separates
        # unsigned from signed); imm 0-7
        # give k=1/0/1/0/2/3/2/3, ANDed
        # with the writemask low 2 bits.
        s1 = [0, 0xFFFFFFFFFFFFFFFF]
        s2 = [0, 1]
        want = [1, 0, 1, 0, 2, 3, 2, 3]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm in range(8):
                    m = run(mod, base(imm),
                            {2: pack_qwords(s1),
                             3: pack_qwords(s2)},
                            k={1: 0xFFFFFFFFFFFFFFFF,
                               2: 0xFFFFFFFFFFFFFFFF})
                    self.assertEqual(m.k[1], want[imm],
                                     imm)
                for mask in (0, 1, 2, 3,
                             0xFFFFFFFFFFFFFFFC):
                    m = run(mod, base(),
                            {2: pack_qwords(s1),
                             3: pack_qwords(s2)},
                            k={1: 0xFFFFFFFFFFFFFFFF,
                               2: mask})
                    self.assertEqual(
                        m.k[1], 1 & mask & 0x3, mask)
                m = run(mod, HIGH,
                        {10: pack_qwords(s1),
                         11: pack_qwords(s2)},
                        k={6: 1,
                           7: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.k[7], 1)
                # memory second source, disp8 x16,
                # SIB index (native vectors)
                m = run(mod, MEM, {2: pack_qwords(s1)},
                        {0: 0x1000},
                        {0x1000: pack_qwords(s2)},
                        k={2: 3})
                self.assertEqual(m.k[1], 0)
                m = run(mod, MEM16, {2: pack_qwords(s1)},
                        {0: 0x1000},
                        {0x1010: pack_qwords(s2)},
                        k={2: 3})
                self.assertEqual(m.k[1], 1)
                m = run(mod, MEMNEG, {2: pack_qwords(s1)},
                        {0: 0x1000},
                        {0x0FF0: pack_qwords(s2)},
                        k={2: 3})
                self.assertEqual(m.k[1], 1)
                m = run(mod, SIB, {2: pack_qwords(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_qwords(s2)},
                        k={3: 3})
                self.assertEqual(m.k[1], 1)
                # destination aliases writemask:
                # mask snapshot read before write
                for mask, exp in ((1, 1), (2, 0),
                                  (3, 1)):
                    m = run(mod, ALIAS,
                            {2: pack_qwords(s1),
                             3: pack_qwords(s2)},
                            k={1: mask})
                    self.assertEqual(m.k[1], exp)


if __name__ == "__main__":
    unittest.main()
