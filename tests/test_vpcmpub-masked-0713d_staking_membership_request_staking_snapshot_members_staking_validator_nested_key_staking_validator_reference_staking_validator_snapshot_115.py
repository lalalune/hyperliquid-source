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


# vpcmpub k1{k2}, xmm2, xmm3, imm8
def base(imm=0):
    return [0x62, 0xF3, 0x6D, 0x0A, 0x3E, 0xCB, imm]


HIGH = [0x62, 0xD3, 0x2D, 0x0E, 0x3E, 0xFB, 0x02]  # k7{k6}, xmm10, xmm11, 2
MEM = [0x62, 0xF3, 0x6D, 0x0A, 0x3E, 0x08, 0x01]  # k1{k2}, xmm2, [rax], 1
MEM16 = [0x62, 0xF3, 0x6D, 0x0A, 0x3E, 0x48, 0x01, 0x02]  # [rax+16], disp8=1 scaled by 16, imm 2
MEMNEG = [0x62, 0xF3, 0x6D, 0x0A, 0x3E, 0x48, 0xFF, 0x00]  # [rax-16], imm 0
SIB = [0x62, 0xB3, 0x6D, 0x0B, 0x3E, 0x0C, 0x01, 0x00]  # k1{k3}, xmm2, [rcx+r8], 0
ALIAS = [0x62, 0xF3, 0x6D, 0x09, 0x3E, 0xCB, 0x00]  # k1{k1}, xmm2, xmm3, 0
W1 = [0x62, 0xF3, 0xED, 0x0A, 0x3E, 0xCB, 0x00]  # EVEX.W=1, separate


def pack_bytes(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFF) << (8 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpcmpub", ("k", 1), ("x", 3), 2 | 2 << 12, 7, 16))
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
                # W=1, unmasked, z=1,
                # EVEX.b register/memory, L'L,
                # V'=0 (src1 xmm18), pp
                # none/F3/F2, U=0, m-mmmm
                # 00/0F/0F38, opcode 3F,
                # k-dest R/R', src2 high,
                # reserved P0 bit, legacy
                # prefix or REX
                for raw in (W1,
                            [0x62, 0xF3, 0x6D, 0x08, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x8A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x3E, 0x08, 0x00],
                            [0x62, 0xF3, 0x6D, 0x2A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x4A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x6A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x02, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6F, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x69, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x3F, 0xCB, 0x00],
                            [0x62, 0x73, 0x6D, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xE3, 0x6D, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xB3, 0x6D, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x62, 0xFB, 0x6D, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x3E, 0xCB, 0x00],
                            [0x48, 0x62, 0xF3, 0x6D, 0x0A, 0x3E, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: unsigned byte lanes
        # src1 S1, src2 S2 (hex below);
        # predicate results for imm 0-7 are
        # 88a1/2508/ada9/0/775e/daf7/5256/
        # ffff, ANDed with the writemask.
        s1 = [0x00, 0x01, 0xFF, 0x7F, 0x80, 0x0A,
              0x0A, 0xFB, 0x64, 0x9C, 0x00, 0x7F,
              0x80, 0x05, 0x05, 0x00]
        s2 = [0x00, 0x00, 0x01, 0x80, 0x7F, 0x0A,
              0x09, 0xFB, 0x9C, 0x64, 0x01, 0x7F,
              0x00, 0x06, 0x04, 0x00]
        want = [0x88A1, 0x2508, 0xADA9, 0x0000,
                0x775E, 0xDAF7, 0x5256, 0xFFFF]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm in range(8):
                    m = run(mod, base(imm),
                            {2: pack_bytes(s1),
                             3: pack_bytes(s2)},
                            k={1: 0xFFFF, 2: 0xFFFF})
                    self.assertEqual(m.k[1], want[imm],
                                     imm)
                for mask in (0, 0x00F0, 0xAAAA,
                             0xFFFFFFFF):
                    m = run(mod, base(),
                            {2: pack_bytes(s1),
                             3: pack_bytes(s2)},
                            k={1: 0xFFFF, 2: mask})
                    self.assertEqual(
                        m.k[1], 0x88A1 & mask & 0xFFFF,
                        mask)
                m = run(mod, HIGH,
                        {10: pack_bytes(s1),
                         11: pack_bytes(s2)},
                        k={6: 0x0FF0, 7: 0xFFFF})
                self.assertEqual(m.k[7], 0x0DA0)
                # memory second source, disp8 x16,
                # SIB index (native vectors)
                m = run(mod, MEM, {2: pack_bytes(s1)},
                        {0: 0x1000},
                        {0x1000: pack_bytes(s2)},
                        k={2: 0xFFFF})
                self.assertEqual(m.k[1], 0x2508)
                m = run(mod, MEM16, {2: pack_bytes(s1)},
                        {0: 0x1000},
                        {0x1010: pack_bytes(s2)},
                        k={2: 0xFFFF})
                self.assertEqual(m.k[1], 0xADA9)
                m = run(mod, MEMNEG, {2: pack_bytes(s1)},
                        {0: 0x1000},
                        {0x0FF0: pack_bytes(s2)},
                        k={2: 0xFFFF})
                self.assertEqual(m.k[1], 0x88A1)
                m = run(mod, SIB, {2: pack_bytes(s1)},
                        {1: 0x1000, 8: 0x10},
                        {0x1010: pack_bytes(s2)},
                        k={3: 0xFFFF})
                self.assertEqual(m.k[1], 0x88A1)
                # destination aliases writemask:
                # mask snapshot read before write
                for mask, exp in ((0xAAAA, 0x88A0),
                                  (0x00F0, 0x00A0)):
                    m = run(mod, ALIAS,
                            {2: pack_bytes(s1),
                             3: pack_bytes(s2)},
                            k={1: mask})
                    self.assertEqual(m.k[1], exp)


if __name__ == "__main__":
    unittest.main()
