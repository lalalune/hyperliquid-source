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


FULL = (1 << 128) - 1
# EVEX.128.66.0F3A 25 imm8: vpternlogd/q xmm0, xmm1, xmm2, 0x96.
# Verified with as/objdump (62 f3 75 08 25 c2 96 /
# 62 f3 f5 08 25 c2 96; k1 changes P2 to 09, ymm to 28).
CASES = {'vpternlogd': [0x62, 0xF3, 0x75, 0x08, 0x25, 0xC2, 0x96],
         'vpternlogq': [0x62, 0xF3, 0xF5, 0x08, 0x25, 0xC2, 0x96]}
# Extended: xmm8, xmm9, xmm10, imm8=1.
EXT = [0x62, 0x53, 0x35, 0x08, 0x25, 0xC2, 0x01]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.cc, 1)
                    self.assertEqual(row.width, 16)
                    self.assertEqual(row.target, 0x96)
                    self.assertEqual(row.size, 7)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, EXT)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.target),
                                 ("vpternlogd", ("x", 8), ("x", 10), 9, 1))
                raw = CASES['vpternlogd']
                # Memory source decodes as m operand.
                self.assertEqual(dec(mod, raw[:5] + [0, 0xFF]).b[0], "m")
                self.assertEqual(dec(mod, raw[:5] + [0, 0xFF]).target,
                                 0xFF)
                # k!=0, L'L!=00, z, broadcast b and V'=0 (src1
                # xmm16+) in P2 are rejected, not modelled.
                for bad_p2 in (0x09, 0x28, 0x48, 0x88, 0x18, 0x00):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:3] + [bad_p2] + raw[4:])
                # pp!=01 (66) and U=0 in P1 are rejected.
                for bad_p1 in (raw[2] & ~3, (raw[2] & ~3) | 2,
                               (raw[2] & ~3) | 3, raw[2] & ~4):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:2] + [bad_p1] + raw[3:])
                # Map must be 0F3A (mm=3) and R'=1 (dest xmm16+
                # outside this emulator) in P0.
                for bad_p0 in (raw[1] & ~3 | 2, raw[1] & ~3 | 1,
                               raw[1] & ~0x10):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [raw[0], bad_p0] + raw[2:])
                # X=0 with a register r/m names xmm16+ (xmm18).
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [raw[0], 0xB3] + raw[2:])
                # Neighbouring opcode 0x26 is not vpternlog.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, raw[:4] + [0x26] + raw[5:])

    def test_execute(self):
        dest = 0x0123456789ABCDEFFEDCBA9876543210
        src1 = 0xF0F0F0F00F0F0F0FAAAAAAAAAAAAAAAA
        src2 = 0xFF00FF00FF00FF005555555555555555
        # imm8 truth table: index dest<<2|src1<<1|src2.
        table = [(0x96, dest ^ src1 ^ src2), (0xF0, dest),
                 (0xCC, src1), (0xAA, src2), (0x00, 0),
                 (0xFF, FULL), (0xC0, dest & src1),
                 (0xFC, dest | src1), (0x3C, dest ^ src1),
                 (0xE8, (dest & src1) | (dest & src2)
                  | (src1 & src2)), (0x01, FULL ^ (dest | src1 | src2))]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, expected in table:
                    raw = CASES['vpternlogd'][:6] + [imm]
                    m = run(mod, raw, {0: dest, 1: src1, 2: src2})
                    self.assertEqual(m.xmm[0], expected & FULL)
                # q form is bitwise identical at 128 bits.
                m = run(mod, CASES['vpternlogq'],
                        {0: dest, 1: src1, 2: src2})
                self.assertEqual(m.xmm[0], dest ^ src1 ^ src2)
                # Memory source and extended registers execute.
                m = run(mod, CASES['vpternlogd'][:5] + [0, 0x96],
                        {0: dest, 1: src1}, {0: 0x1000},
                        {0x1000: src2})
                self.assertEqual(m.xmm[0], dest ^ src1 ^ src2)
                m = run(mod, EXT, {8: dest, 9: src1, 10: src2})
                self.assertEqual(m.xmm[8],
                                 FULL ^ (dest | src1 | src2))
                # Dest aliasing src1/src2 reads old values:
                # xmm0,xmm0,xmm2 imm F0 keeps dest; imm AA
                # copies src2 even when src2 is dest itself
                # (xmm0,xmm1,xmm0: 62 f3 75 08 25 c0 aa).
                m = run(mod, [0x62, 0xF3, 0x75, 0x08, 0x25, 0xC0, 0xAA],
                        {0: dest, 1: src1})
                self.assertEqual(m.xmm[0], dest)


if __name__ == "__main__":
    unittest.main()
