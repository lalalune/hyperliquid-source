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


# vscalefpd xmm1, xmm2, xmm3 (EVEX.NDS.128.66.0F38.W1 2C /r,
# native-verified; dest ModRM reg, src1 EVEX.vvvv, src2 ModRM r/m)
CASE = [0x62, 0xF2, 0xED, 0x08, 0x2C, 0xCB]
# vscalefpd xmm11, xmm10, xmm12 (high registers)
HIGH = [0x62, 0x52, 0xAD, 0x08, 0x2C, 0xDC]
# Native vectors per lane (src1 bits, src2 bits, result bits);
# the high lane is 100.0 scaled by -1.0 giving 50.0 in every
# vector, so both packed lanes are checked.
HI_A = 0x4059000000000000
HI_B = 0xBFF0000000000000
HI_R = 0x4049000000000000
VECTORS = [(0x3FF8000000000000, 0x4007333333333333, 0x4018000000000000),
           (0x3FF8000000000000, 0xC007333333333333, 0x3FC8000000000000),
           (0xC008000000000000, 0x3FE0000000000000, 0xC008000000000000),
           (0x3FF0000000000000, 0x408FF80000000000, 0x7FE0000000000000),
           (0x3FF0000000000000, 0x4090000000000000, 0x7FF0000000000000),
           (0x3FF0000000000000, 0xC090C80000000000, 0x0000000000000001),
           (0x3FF0000000000000, 0xC090CC0000000000, 0x0000000000000000),
           (0x4008000000000000, 0xC090CC0000000000, 0x0000000000000002),
           (0x7FEFFFFFFFFFFFFF, 0x3FF0000000000000, 0x7FF0000000000000),
           (0x7FEFFFFFFFFFFFFF, 0x0000000000000000, 0x7FEFFFFFFFFFFFFF),
           (0x0000000000000001, 0x3FF0000000000000, 0x0000000000000002),
           (0x0000000000000003, 0xBFF0000000000000, 0x0000000000000002),
           (0x0000000000000002, 0xC000000000000000, 0x0000000000000000),
           (0x0000000000000000, 0x7FF0000000000000, 0xFFF8000000000000),
           (0x8000000000000000, 0xFFF0000000000000, 0x8000000000000000),
           (0x7FF0000000000000, 0xFFF0000000000000, 0xFFF8000000000000),
           (0x7FF0000000000000, 0xC1CDCD6500000000, 0x7FF0000000000000),
           (0xFFF0000000000000, 0x7FF0000000000000, 0xFFF0000000000000),
           (0x3FF0000000000000, 0x7FF0000000000000, 0x7FF0000000000000),
           (0x3FF0000000000000, 0xFFF0000000000000, 0x0000000000000000),
           (0xC000000000000000, 0x7FF0000000000000, 0xFFF0000000000000),
           (0x7FF8000000000001, 0x4000000000000000, 0x7FF8000000000001),
           (0x7FF0000000000001, 0x4000000000000000, 0x7FF8000000000001),
           (0x4000000000000000, 0xFFF8123456789ABC, 0xFFF8123456789ABC),
           (0x4000000000000000, 0x7FF0000000000001, 0x7FF8000000000001),
           (0x7FF8000000000001, 0xFFF8000000000002, 0x7FF8000000000001),
           (0x3FF0000000000000, 0x7E37E43C8800759C, 0x7FF0000000000000),
           (0x3FF0000000000000, 0xFE37E43C8800759C, 0x0000000000000000),
           (0x3FF8000000000000, 0x3FEFF7CED916872B, 0x3FF8000000000000),
           (0x0010000000000000, 0xC04A000000000000, 0x0000000000000001),
           (0x0010000000000000, 0xC04A800000000000, 0x0000000000000000),
           (0xBFF8000000000000, 0x4000000000000000, 0xC018000000000000)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vscalefpd", ("x", 1), ("x", 3),
                                  2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vscalefpd", ("x", 11), ("x", 12),
                                  10))
                # L'L=01/10 (ymm/zmm, native-valid),
                # L'L=11 (native #UD), EVEX.b SAE
                # (native-valid), memory src2 [rcx]/
                # [rcx+64]/[rcx-64] (native-valid, disp8
                # scaled by 16), EVEX.b with memory
                # (native-valid m64 broadcast), z
                # (native #UD), aaa masked with/without
                # z (native-valid), EVEX.V'=0 (src1
                # xmm18), EVEX.R'=0 (dest xmm17), src2
                # xmm19, EVEX.W=0 (native-valid packed
                # float32 sibling), pp none/F3/F2,
                # m-mmmm 0F/0F3A/00, opcode 2D
                # (native-valid scalar sibling) / 2B
                # (native #UD), reserved EVEX bits incl.
                # EVEX.U=0, and a legacy 66 prefix or REX
                # before EVEX
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x2C, 0x09],
                            [0x62, 0xF2, 0xED, 0x08, 0x2C, 0x49, 0x04],
                            [0x62, 0xF2, 0xED, 0x08, 0x2C, 0x49, 0xFC],
                            [0x62, 0xF2, 0xED, 0x18, 0x2C, 0x09],
                            [0x62, 0xF2, 0xED, 0x88, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x2C, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x2B, 0xCB],
                            [0x62, 0xFA, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF6, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x08, 0x2C, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x2C, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x2C, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for a, b, expected in VECTORS:
                with self.subTest(mod=mod.__name__,
                                  a=hex(a), b=hex(b)):
                    m = run(mod, CASE,
                            {1: 0xDEADBEEFDEADBEEFDEADBEEFDEADBEEF,
                             2: (HI_A << 64) | a,
                             3: (HI_B << 64) | b})
                    self.assertEqual(m.xmm[1],
                                     (HI_R << 64) | expected)
            with self.subTest(mod=mod.__name__, op="flags"):
                m = run(mod, CASE,
                        {2: (HI_A << 64) | 0x3FF8000000000000,
                         3: (HI_B << 64) | 0x4000000000000000})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1],
                                 (HI_R << 64) | 0x4018000000000000)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH,
                        {10: (HI_A << 64) | 0x3FF0000000000000,
                         12: (HI_B << 64) | 0x4000000000000000})
                self.assertEqual(m.xmm[11],
                                 (HI_R << 64) | 0x4010000000000000)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                raw = [0x62, 0xF2, 0xED, 0x08, 0x2C, 0xD3]
                m = run(mod, raw,
                        {2: (HI_A << 64) | 0x3FF8000000000000,
                         3: (HI_B << 64) | 0x4000000000000000})
                self.assertEqual(m.xmm[2],
                                 (HI_R << 64) | 0x4018000000000000)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                raw = [0x62, 0xF2, 0xED, 0x08, 0x2C, 0xDB]
                m = run(mod, raw,
                        {2: (HI_A << 64) | 0x3FF8000000000000,
                         3: (HI_B << 64) | 0x4000000000000000})
                self.assertEqual(m.xmm[3],
                                 (HI_R << 64) | 0x4018000000000000)


if __name__ == "__main__":
    unittest.main()
