import pathlib
import struct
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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpshufbitqmb k1, xmm2, xmm3 (objdump-verified EVEX)
CASE = [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCB]
# vpshufbitqmb k7, xmm10, xmm12 (high registers)
HIGH = [0x62, 0xD2, 0x2D, 0x08, 0x8F, 0xFC]
# vpshufbitqmb k2, xmm3, [rcx] / k1, xmm2,
# [rcx+16] / [rcx-16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0x65, 0x08, 0x8F, 0x11]
MEM16 = [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0x49, 0xFF]
# vpshufbitqmb k1, xmm2, [rax+rcx*2+16] (SIB)
SIB = [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0x4C, 0x48, 0x01]
# vpshufbitqmb k1, xmm2, [r8+r9*4+16]
SIBHI = [0x62, 0x92, 0x6D, 0x08, 0x8F, 0x4C, 0x88, 0x01]
# vpshufbitqmb k1, xmm2, [rip+16]
RIP = [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0x0D,
       0x10, 0x00, 0x00, 0x00]
# vpshufbitqmb k1, xmm2, xmm2 (data aliases index)
ALIAS = [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCA]

# Native vectors (AVX512BITALG/VL): dest bit
# q*8+i is bit (index byte & 63) of data qword q.
DATA1 = (0xFEDCBA9876543210 << 64
         | 0x0123456789ABCDEF)
IDX1 = int.from_bytes(bytes(
    [0, 1, 2, 3, 4, 5, 6, 7,
     63, 62, 61, 60, 59, 58, 57, 56]), "little")
EXPECT1 = 0x7FEF
DATA2 = (0x00FF00FF00FF00FF << 64
         | 0x8000000000000001)
IDX2 = int.from_bytes(bytes(
    [64, 65, 128, 255, 7, 8, 15, 31,
     0, 8, 16, 24, 32, 40, 48, 56]), "little")
EXPECT2 = 0x550D
DATA3 = 0xFFFFFFFFFFFFFFFF
IDX3 = int.from_bytes(bytes([5] * 16), "little")
EXPECT3 = 0x00FF
DATA4 = (0x5555555555555555 << 64
         | 0xAAAAAAAAAAAAAAAA)
IDX4 = int.from_bytes(bytes([0, 63] * 8), "little")
EXPECT4 = 0x55AA
EXPECT_ALIAS = 0xEEA0


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpshufbitqmb", ("k", 1),
                                  ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpshufbitqmb", ("k", 7),
                                  ("x", 12), 10))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 2),
                                  ("m", 1, None, 1, 0, False), 3))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_16)
                self.assertEqual(row.b,
                                 ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, 1, 2, 16, False), 8))
                row = dec(mod, SIBHI)
                self.assertEqual(row.b, ("m", 8, 9, 4, 16, False))
                row = dec(mod, RIP)
                self.assertEqual((row.b, row.size),
                                 (("m", None, None, 1, 26, False), 10))
                # W=1, U=0, R=0, R'=0, EVEX.b reg/mem,
                # z aaa=0, z+aaa=2, L'L=11, pp
                # F3/F2/none, m-mmmm 0F/0F3A/00,
                # opcodes 8E/90, legacy 66/REX, VEX
                # (all native #UD); ymm/zmm, aaa=2,
                # V'=0 data xmm18, X=0 index xmm19
                # (native-valid, unmodelled)
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x69, 0x08, 0x8F, 0xCB],
                            [0x62, 0x72, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x8F, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x8A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x8E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x90, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCB],
                            [0xC4, 0xE2, 0x6D, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x8F, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x8F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for data, idx, expect in (
                        (DATA1, IDX1, EXPECT1),
                        (DATA2, IDX2, EXPECT2),
                        (DATA3, IDX3, EXPECT3),
                        (DATA4, IDX4, EXPECT4)):
                    m = run(mod, CASE, {2: data, 3: idx})
                    self.assertEqual(m.k[1], expect)
                    self.assertEqual(m.xmm[2], data)
                    self.assertEqual(m.xmm[3], idx)
                m = run(mod, HIGH, {10: DATA1, 12: IDX1})
                self.assertEqual(m.k[7], EXPECT1)
                m = run(mod, ALIAS, {2: DATA1})
                self.assertEqual(m.k[1], EXPECT_ALIAS)
                # mem128 index source, disp8 x16
                m = run(mod, MEM16, {2: DATA1},
                        regs={1: 0x1000}, mem={0x1010: IDX1})
                self.assertEqual(m.k[1], EXPECT1)
                m = run(mod, MEM, {3: DATA2},
                        regs={1: 0x1000}, mem={0x1000: IDX2})
                self.assertEqual(m.k[2], EXPECT2)
                # SIB [rax+rcx*2+16] = 0x1000+4+16
                m = run(mod, SIB, {2: DATA4},
                        regs={0: 0x1000, 1: 2},
                        mem={0x1014: IDX4})
                self.assertEqual(m.k[1], EXPECT4)
                # SIB high GPRs [r8+r9*4+16]
                m = run(mod, SIBHI, {2: DATA3},
                        regs={8: 0x1000, 9: 2},
                        mem={0x1018: IDX3})
                self.assertEqual(m.k[1], EXPECT3)


if __name__ == "__main__":
    unittest.main()
