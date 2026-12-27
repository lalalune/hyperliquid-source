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


# vcvtusi2sd xmm1, xmm2, eax (W0) and xmm1, xmm2, rax (W1)
CASE = [0x62, 0xF1, 0x6F, 0x08, 0x7B, 0xC8]
CASE64 = [0x62, 0xF1, 0xEF, 0x08, 0x7B, 0xC8]
# vcvtusi2sd xmm11, xmm10, r11d / r11 (high registers)
HIGH = [0x62, 0x51, 0x2F, 0x08, 0x7B, 0xDB]
HIGH64 = [0x62, 0x51, 0xAF, 0x08, 0x7B, 0xDB]
# vcvtusi2sd xmm1, xmm2, [rcx] / [rcx+4] W0 (disp8 scaled by 4)
MEM = [0x62, 0xF1, 0x6F, 0x08, 0x7B, 0x09]
MEM4 = [0x62, 0xF1, 0x6F, 0x08, 0x7B, 0x49, 0x01]
# vcvtusi2sd xmm1, xmm2, [rcx+8] W1 (disp8 scaled by 8)
MEM64 = [0x62, 0xF1, 0xEF, 0x08, 0x7B, 0x49, 0x01]
# vcvtusi2sd xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB = [0x62, 0xB1, 0x6F, 0x08, 0x7B, 0x0C, 0x01]


def packd(lo, hi):
    return lo | hi << 64


UPPER = 0x1122334455667788
OLD_UPPER = 0xAABBCCDDEEFF0011
S1 = packd(0x3FF0000000000000, UPPER)
UINT32_MAX_D = 0x41EFFFFFFFE00000
UINT64_MAX_D = 0x43F0000000000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtusi2sd", ("x", 1), ("r", 0), 2, 6, 4))
                row = dec(mod, CASE64)
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 1), ("r", 0), 2, 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 11), ("r", 11), 10, 4))
                row = dec(mod, HIGH64)
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 11), ("r", 11), 10, 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 4, False), 7))
                row = dec(mod, MEM64)
                self.assertEqual((row.b, row.width),
                                 (("m", 1, None, 1, 8, False), 8))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # EVEX.X=0 with mod=3 is native-valid and
                # ignored for a GP r/m source (eax here)
                row = dec(mod, [0x62, 0xB1, 0x6F, 0x08, 0x7B, 0xC8])
                self.assertEqual(row.b, ("r", 0))
                # L'L=01/10 and EVEX.b register form
                # (native-valid rounding/SAE, unmodelled),
                # EVEX.b memory form, z, writemask aaa=1,
                # z+aaa=1, EVEX.V'=0 (src1 xmm18+),
                # EVEX.R'=0 (dest xmm17+), pp none/66
                # (native #UD) and pp F3 (VCVTUSI2SS),
                # m-mmmm 0F38/0F3A, opcode 2A (EVEX
                # VCVTSI2SD) and 00, legacy 66/F2 prefix
                # or REX before EVEX, and the VEX form
                for raw in ([0x62, 0xF1, 0x6F, 0x28, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x48, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x18, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x18, 0x7B, 0x09],
                            [0x62, 0xF1, 0x6F, 0x88, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x09, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x89, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x00, 0x7B, 0xC8],
                            [0x62, 0xE1, 0x6F, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6C, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6D, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x6F, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF3, 0x6F, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x08, 0x00, 0xC8],
                            [0x66, 0x62, 0xF1, 0x6F, 0x08, 0x7B, 0xC8],
                            [0xF2, 0x62, 0xF1, 0x6F, 0x08, 0x7B, 0xC8],
                            [0x48, 0x62, 0xF1, 0x6F, 0x08, 0x7B, 0xC8],
                            [0xC5, 0xEB, 0x7B, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="w0"):
                # Native: eax=0xFFFFFFFF (upper rax bits
                # ignored) -> 4294967295.0, upper from src1
                m = run(mod, CASE,
                        {1: packd(0x4000000000000000, OLD_UPPER), 2: S1},
                        {0: 0x12345678FFFFFFFF})
                self.assertEqual(m.xmm[1], packd(UINT32_MAX_D, UPPER))
                self.assertEqual(m.xmm[2], S1)
                m = run(mod, CASE, {1: packd(0, OLD_UPPER), 2: S1},
                        {0: 0xFFFFFFFF00000000})
                self.assertEqual(m.xmm[1], packd(0, UPPER))
                m = run(mod, CASE, {1: packd(0, OLD_UPPER), 2: S1},
                        {0: 1})
                self.assertEqual(m.xmm[1],
                                 packd(0x3FF0000000000000, UPPER))
            with self.subTest(mod=mod.__name__, op="w1"):
                m = run(mod, CASE64, {1: packd(0, OLD_UPPER), 2: S1},
                        {0: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.xmm[1], packd(UINT64_MAX_D, UPPER))
                # Round-to-nearest-even ties at 2**53
                # (native) and exact 2**63
                for rax, expect in (((1 << 53) + 1, 0x4340000000000000),
                                    ((1 << 53) + 3, 0x4340000000000002),
                                    (1 << 63, 0x43E0000000000000),
                                    (0, 0)):
                    m = run(mod, CASE64,
                            {1: packd(0, OLD_UPPER), 2: S1}, {0: rax})
                    self.assertEqual(m.xmm[1], packd(expect, UPPER))
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: packd(0, OLD_UPPER), 10: S1},
                        {11: 0xFFFFFFFF})
                self.assertEqual(m.xmm[11], packd(UINT32_MAX_D, UPPER))
                m = run(mod, HIGH64, {11: packd(0, OLD_UPPER), 10: S1},
                        {11: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.xmm[11], packd(UINT64_MAX_D, UPPER))
            with self.subTest(mod=mod.__name__, op="mem"):
                # W0 reads only 4 bytes at [rcx]
                m = run(mod, MEM, {1: packd(0, OLD_UPPER), 2: S1},
                        {1: 0x1000},
                        {0x1000: packd(0x12345678FFFFFFFF,
                                       0xFEEDFACE12345678)})
                self.assertEqual(m.xmm[1], packd(UINT32_MAX_D, UPPER))
                # [rcx+4] disp8=1 scaled by 4: upper half
                m = run(mod, MEM4, {1: packd(0, OLD_UPPER), 2: S1},
                        {1: 0x1000},
                        {0x1000: packd(0x00000001FFFFFFFF,
                                       0xFEEDFACE12345678)})
                self.assertEqual(m.xmm[1],
                                 packd(0x3FF0000000000000, UPPER))
                # W1 [rcx+8] disp8=1 scaled by 8, 8-byte read
                m = run(mod, MEM64, {1: packd(0, OLD_UPPER), 2: S1},
                        {1: 0x1000},
                        {0x1000: packd(0x1111111111111111,
                                       0x2222222222222222),
                         0x1008: packd(0xFFFFFFFFFFFFFFFF,
                                       0xFEEDFACE12345678)})
                self.assertEqual(m.xmm[1], packd(UINT64_MAX_D, UPPER))
            with self.subTest(mod=mod.__name__, op="alias"):
                # vcvtusi2sd xmm2, xmm2, eax with eax=3
                m = run(mod, [0x62, 0xF1, 0x6F, 0x08, 0x7B, 0xD0],
                        {2: S1}, {0: 3})
                self.assertEqual(m.xmm[2],
                                 packd(0x4008000000000000, UPPER))


if __name__ == "__main__":
    unittest.main()
