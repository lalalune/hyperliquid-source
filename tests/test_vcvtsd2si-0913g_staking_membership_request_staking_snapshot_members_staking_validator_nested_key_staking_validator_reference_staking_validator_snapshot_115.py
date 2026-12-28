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


# vcvtsd2si rax, xmm1 (EVEX.LIG.F2.0F.W1 2D /r,
# native-verified; vvvv=1111 reserved; dest GPR is
# ModRM reg, source xmm is ModRM r/m)
CASE = [0x62, 0xF1, 0xFF, 0x08, 0x2D, 0xC1]
# vcvtsd2si r11, xmm12 (high registers)
HIGH = [0x62, 0x51, 0xFF, 0x08, 0x2D, 0xDC]
INDEF = 1 << 63
# Native vectors (low float64 bits -> r64 result),
# round-to-nearest-even: ties to even, negative
# ties, NaN/inf/out-of-range -> indefinite.
VECTORS = [(0x4004000000000000, 2),
           (0x400C000000000000, 4),
           (0x3FE0000000000000, 0),
           (0x3FF8000000000000, 2),
           (0xBFE0000000000000, 0),
           (0xBFF8000000000000, (1 << 64) - 2),
           (0xC004000000000000, (1 << 64) - 2),
           (0xBFD999999999999A, 0),
           (0xBFE3333333333333, (1 << 64) - 1),
           (0x0000000000000000, 0),
           (0x8000000000000000, 0),
           (0x41F0000000000000, 1 << 32),
           (0x43ABC16D674EC800, 1000000000000000000),
           (0xC3ABC16D674EC800,
            (1 << 64) - 1000000000000000000),
           (0x43DF399B1438A100, 9000000000000000000),
           (0x43E02207973F6440, INDEF),
           (0xC3E02207973F6440, INDEF),
           (0x43DFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFC00),
           (0x43E0000000000000, INDEF),
           (0xC3E0000000000000, INDEF),
           (0x7FF0000000000000, INDEF),
           (0xFFF0000000000000, INDEF),
           (0x7FF8000000000000, INDEF),
           (0x40FE240C00000000, 123457)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtsd2si", ("r", 0), ("x", 1),
                                  None, 6, 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtsd2si", ("r", 11), ("x", 12),
                                  None))
                # L'L=01/10 ignored (LIG, native-valid)
                for p2 in (0x28, 0x48):
                    row = dec(mod, [0x62, 0xF1, 0xFF, p2,
                                    0x2D, 0xC1])
                    self.assertEqual(row.op, "vcvtsd2si")
                # L'L=11, EVEX.b embedded rounding
                # (rn/rz-sae, native-valid) and EVEX.b
                # with memory (native #UD), memory
                # source [rcx]/[rcx+16]/[rcx-16]
                # (native-valid, disp8 scaled by 8),
                # z/aaa (native #UD), EVEX.V'=0,
                # EVEX.vvvv != 1111, EVEX.R'=0, source
                # xmm17, W=0 (r32 form), pp F3
                # (native-valid) and 66/none (native
                # #UD), m-mmmm 0F38/00/0F3A, opcode 2C
                # (truncating) and 2A, reserved EVEX
                # bits incl. EVEX.U=0, and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0xFF, 0x68, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFF, 0x18, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFF, 0x78, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFF, 0x18, 0x2D, 0x01],
                            [0x62, 0xF1, 0xFF, 0x08, 0x2D, 0x01],
                            [0x62, 0xF1, 0xFF, 0x08, 0x2D, 0x41, 0x02],
                            [0x62, 0xF1, 0xFF, 0x08, 0x2D, 0x41, 0xFE],
                            [0x62, 0xF1, 0xFF, 0x88, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFF, 0x09, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFF, 0x89, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFF, 0x00, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xF7, 0x08, 0x2D, 0xC1],
                            [0x62, 0xE1, 0xFF, 0x08, 0x2D, 0xC1],
                            [0x62, 0xB1, 0xFF, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFE, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFD, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFC, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF2, 0xFF, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF0, 0xFF, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF3, 0xFF, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFF, 0x08, 0x2C, 0xC1],
                            [0x62, 0xF1, 0xFF, 0x08, 0x2A, 0xC1],
                            [0x62, 0xF5, 0xFF, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFB, 0x08, 0x2D, 0xC1],
                            [0x66, 0x62, 0xF1, 0xFF, 0x08, 0x2D, 0xC1],
                            [0x48, 0x62, 0xF1, 0xFF, 0x08, 0x2D, 0xC1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for bits, expected in VECTORS:
                with self.subTest(mod=mod.__name__, bits=hex(bits)):
                    # upper source bits are garbage/ignored,
                    # dest preset is fully overwritten
                    m = run(mod, CASE,
                            {1: (0x5A5A5A5A5A5A5A5A << 64) | bits},
                            regs={0: 0x0123456789ABCDEF})
                    self.assertEqual(m.regs[0], expected)
            with self.subTest(mod=mod.__name__, op="flags"):
                m = run(mod, CASE, {1: 0x400C000000000000})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.regs[0], 4)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {12: 0x40FE240C00000000},
                        regs={11: 0x0123456789ABCDEF})
                self.assertEqual(m.regs[11], 123457)


if __name__ == "__main__":
    unittest.main()
