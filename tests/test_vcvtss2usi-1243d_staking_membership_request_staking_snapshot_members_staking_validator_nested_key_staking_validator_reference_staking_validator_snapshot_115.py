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


# vcvtss2usi rax, xmm1 (EVEX.LIG.F3.0F.W1 79 /r,
# native-verified; vvvv=1111 reserved; dest GPR is
# ModRM reg, source xmm is ModRM r/m)
CASE = [0x62, 0xF1, 0xFE, 0x08, 0x79, 0xC1]
# vcvtss2usi r11, xmm12 (high registers)
HIGH = [0x62, 0x51, 0xFE, 0x08, 0x79, 0xDC]
MASK64 = (1 << 64) - 1
# Native vectors (low float32 bits -> r64 result),
# round-to-nearest-even: ties to even, -0.5 -> 0,
# NaN/inf/out-of-range -> all ones.
VECTORS = [(0x40200000, 2), (0x40600000, 4),
           (0x3F000000, 0), (0x3FC00000, 2),
           (0xBF000000, 0), (0xBECCCCCD, 0),
           (0xBF19999A, MASK64), (0xBF800000, MASK64),
           (0x00000000, 0), (0x80000000, 0),
           (0x4F800000, 1 << 32),
           (0x5F0AC723, 0x8AC7230000000000),
           (0x5F83D6C8, MASK64), (0x7F800000, MASK64),
           (0xFF800000, MASK64), (0x7FC00000, MASK64),
           (0x47F12060, 123457)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtss2usi", ("r", 0), ("x", 1),
                                  None, 6, 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtss2usi", ("r", 11), ("x", 12),
                                  None))
                # L'L=01/10 ignored (LIG, native-valid)
                for p2 in (0x28, 0x48):
                    row = dec(mod, [0x62, 0xF1, 0xFE, p2,
                                    0x79, 0xC1])
                    self.assertEqual(row.op, "vcvtss2usi")
                # L'L=11, EVEX.b embedded rounding
                # (rn/rz-sae, native-valid) and EVEX.b
                # with memory (native #UD), memory
                # source [rcx]/[rcx+16]/[rcx-16]
                # (native-valid, disp8 scaled by 4),
                # z/aaa (native #UD), EVEX.V'=0,
                # EVEX.vvvv != 1111, EVEX.R'=0, source
                # xmm17, W=0 (r32 form), pp 66/none/F2
                # (vcvtpd2uqq/vcvtpd2udq/vcvtsd2usi),
                # m-mmmm 0F38/00/0F3A, opcode 78
                # (vcvttss2usi) and 7B (vcvtusi2ss),
                # reserved EVEX bits incl. EVEX.U=0,
                # and a legacy 66 prefix or REX
                for raw in ([0x62, 0xF1, 0xFE, 0x68, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFE, 0x18, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFE, 0x78, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFE, 0x18, 0x79, 0x01],
                            [0x62, 0xF1, 0xFE, 0x08, 0x79, 0x01],
                            [0x62, 0xF1, 0xFE, 0x08, 0x79, 0x41, 0x04],
                            [0x62, 0xF1, 0xFE, 0x08, 0x79, 0x41, 0xFC],
                            [0x62, 0xF1, 0xFE, 0x88, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFE, 0x09, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFE, 0x89, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFE, 0x00, 0x79, 0xC1],
                            [0x62, 0xF1, 0xF6, 0x08, 0x79, 0xC1],
                            [0x62, 0xE1, 0xFE, 0x08, 0x79, 0xC1],
                            [0x62, 0xB1, 0xFE, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFD, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFC, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFF, 0x08, 0x79, 0xC1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x79, 0xC1],
                            [0x62, 0xF0, 0xFE, 0x08, 0x79, 0xC1],
                            [0x62, 0xF3, 0xFE, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFE, 0x08, 0x78, 0xC1],
                            [0x62, 0xF1, 0xFE, 0x08, 0x7B, 0xC1],
                            [0x62, 0xF5, 0xFE, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0xFA, 0x08, 0x79, 0xC1],
                            [0x66, 0x62, 0xF1, 0xFE, 0x08, 0x79, 0xC1],
                            [0x48, 0x62, 0xF1, 0xFE, 0x08, 0x79, 0xC1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for bits, expected in VECTORS:
                with self.subTest(mod=mod.__name__, bits=hex(bits)):
                    # upper source bits are garbage/ignored,
                    # dest preset is fully overwritten
                    m = run(mod, CASE,
                            {1: (0x5A5A5A5A5A5A5A5A << 64) |
                                0x5A5A5A5A00000000 | bits},
                            regs={0: 0x0123456789ABCDEF})
                    self.assertEqual(m.regs[0], expected)
            with self.subTest(mod=mod.__name__, op="flags"):
                m = run(mod, CASE, {1: 0x40600000})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.regs[0], 4)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {12: 0x47F12060},
                        regs={11: 0x0123456789ABCDEF})
                self.assertEqual(m.regs[11], 123457)


if __name__ == "__main__":
    unittest.main()
