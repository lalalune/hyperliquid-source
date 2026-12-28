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


# vpshufbitqmb k1{k2}, xmm2, xmm3
def base():
    return [0x62, 0xF2, 0x6D, 0x0A, 0x8F, 0xCB]


HIGH = [0x62, 0xD2, 0x2D, 0x0E, 0x8F, 0xFB]  # k7{k6}, xmm10, xmm11
MEM = [0x62, 0xF2, 0x6D, 0x0A, 0x8F, 0x08]  # k1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0x6D, 0x0A, 0x8F, 0x48, 0x01]  # [rax+16], disp8=1 scaled by 16
MEMNEG = [0x62, 0xF2, 0x6D, 0x0A, 0x8F, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0x6D, 0x0B, 0x8F, 0x0C, 0x01]  # k1{k3}, xmm2, [rcx+r8]
ALIAS = [0x62, 0xF2, 0x6D, 0x09, 0x8F, 0xCB]  # k1{k1}, xmm2, xmm3
W1 = [0x62, 0xF2, 0xED, 0x0A, 0x8F, 0xCB]  # EVEX.W=1, separate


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
                                 ("vpshufbitqmb", ("k", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("x", 11), 10 | 6 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # W=1, unmasked, z=1,
                # EVEX.b register/memory, L'L,
                # V'=0 (src1 xmm18), pp
                # none/F3/F2, U=0, m-mmmm
                # 00/0F/0F3A, opcode 8E,
                # k-dest R/R', src2-19, reserved P0
                # bit, legacy prefix or REX
                for raw in (W1,
                            [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x8A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x8F, 0x08],
                            [0x62, 0xF2, 0x6D, 0x2A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x8E, 0xCB],
                            [0x62, 0xC2, 0x6D, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x0A, 0x8F, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x8F, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x8F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1 data qwords
        # 00000000ffffffff / 7fffffff80000000,
        # src2 index bytes 01 00 00 00 ff ff
        # ff ff / 00 00 00 80 00 00 00 00
        # (hex, low byte first) select bits
        # 1,0,0,0,63,63,63,63 and 0s, giving
        # 0x000f before the writemask.
        s1 = [0xFFFFFFFF, 0x00000000,
              0x80000000, 0x7FFFFFFF]
        s2 = [0x00000001, 0xFFFFFFFF,
              0x80000000, 0x00000000]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in (0, 0xFFFF, 0x000F, 0x00F0,
                             0x0F0F, 0xAAAA, 0x1234,
                             0xFFFFFFFF):
                    m = run(mod, base(),
                            {2: pack_dwords(s1),
                             3: pack_dwords(s2)},
                            k={1: 0xFFFF, 2: mask})
                    self.assertEqual(m.k[1], 0x000F & mask & 0xFFFF,
                                     mask)
                m = run(mod, HIGH,
                        {10: pack_dwords(s1),
                         11: pack_dwords(s2)},
                        k={6: 0xAAAA, 7: 0xFFFF})
                self.assertEqual(m.k[7], 0x000A)
                # memory index source, disp8 x16,
                # SIB index (native vectors: index
                # bytes all-0xff select bit 63 of
                # each data qword, both 0; all-0x22
                # selects bit 34, 0 in qword 0 and
                # 1 in qword 1, giving 0xff00)
                m = run(mod, MEM, {2: pack_dwords(s1)},
                        {0: 0x1000},
                        {0x1000: pack_dwords([0xFFFFFFFF] * 4)},
                        k={2: 0xFFFF})
                self.assertEqual(m.k[1], 0x0000)
                m = run(mod, MEM16, {2: pack_dwords(s1)},
                        {0: 0x1000},
                        {0x1010: pack_dwords([0x22222222] * 4)},
                        k={2: 0x0F0F})
                self.assertEqual(m.k[1], 0x0F00)
                m = run(mod, MEMNEG, {2: pack_dwords(s1)},
                        {0: 0x1000},
                        {0x0FF0: pack_dwords([0x22222222] * 4)},
                        k={2: 0xFFFF})
                self.assertEqual(m.k[1], 0xFF00)
                m = run(mod, SIB, {2: pack_dwords(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_dwords([0x22222222] * 4)},
                        k={3: 0xFFFF})
                self.assertEqual(m.k[1], 0xFF00)
                # destination aliases writemask:
                # mask snapshot read before write
                for mask, want in ((0xF, 0xF), (0xA, 0xA),
                                   (0x0, 0x0)):
                    m = run(mod, ALIAS,
                            {2: pack_dwords(s1),
                             3: pack_dwords(s2)},
                            k={1: mask})
                    self.assertEqual(m.k[1], want)


if __name__ == "__main__":
    unittest.main()
