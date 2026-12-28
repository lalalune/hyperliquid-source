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


# vcvtss2si eax, xmm1 (W0) / rax, xmm1 (W1)
W0 = [0x62, 0xF1, 0x7E, 0x08, 0x2D, 0xC1]
W1 = [0x62, 0xF1, 0xFE, 0x08, 0x2D, 0xC1]
# vcvtss2si r11d/r11, xmm10 (high registers)
HIGH0 = [0x62, 0x51, 0x7E, 0x08, 0x2D, 0xDA]
HIGH1 = [0x62, 0x51, 0xFE, 0x08, 0x2D, 0xDA]
# vcvtss2si eax, [rcx] / rax, [rcx+4] (disp8 scaled by 4)
MEM = [0x62, 0xF1, 0x7E, 0x08, 0x2D, 0x01]
MEM4 = [0x62, 0xF1, 0xFE, 0x08, 0x2D, 0x41, 0x01]
# vcvtss2si eax, [rcx+r8] (EVEX.X SIB index extension)
SIB = [0x62, 0xB1, 0x7E, 0x08, 0x2D, 0x04, 0x01]
# vcvtss2si ecx, [rcx] (destination aliases memory base)
ALIAS = [0x62, 0xF1, 0x7E, 0x08, 0x2D, 0x09]


def bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, W0)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vcvtss2si", ("r", 0), ("x", 1), 6, 4))
                row = dec(mod, W1)
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 0), ("x", 1), 8))
                row = dec(mod, HIGH0)
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 11), ("x", 10), 4))
                row = dec(mod, HIGH1)
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 11), ("x", 10), 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("r", 0), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size, row.width),
                                 (("m", 1, None, 1, 4, False), 7, 8))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # writemask/z (native #UD), EVEX.b SAE and
                # L'L != 00 (native-valid, unsupported), pp
                # none/66 (native #UD) and F2 (double
                # form), m-mmmm 00/0F38/0F3A, EVEX.vvvv
                # != 1111, EVEX.V' = 0, EVEX.R' = 0,
                # EVEX.X = 0 with mod=3 (source xmm16+),
                # opcode 2C (truncating form), legacy
                # prefix or REX before EVEX, VEX form
                for raw in ([0x62, 0xF1, 0x7E, 0x09, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x88, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x89, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x18, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x18, 0x2D, 0x01],
                            [0x62, 0xF1, 0x7E, 0x28, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x48, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x68, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7C, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7D, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF0, 0x7E, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x76, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x00, 0x2D, 0xC1],
                            [0x62, 0xE1, 0x7E, 0x08, 0x2D, 0xC1],
                            [0x62, 0xB1, 0x7E, 0x08, 0x2D, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x2C, 0xC1],
                            [0xF3, 0x62, 0xF1, 0x7E, 0x08, 0x2D, 0xC1],
                            [0x48, 0x62, 0xF1, 0x7E, 0x08, 0x2D, 0xC1],
                            [0xC5, 0xFA, 0x2D, 0xC1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: round-to-nearest-even ties,
        # signed edges, sign-bit indefinite for
        # NaN/inf/out-of-range at both widths
        cases = [(0.0, 0, 0), (0.4, 0, 0), (0.5, 0, 0),
                 (1.5, 2, 2), (2.5, 2, 2), (3.5, 4, 4),
                 (2.9, 3, 3), (-0.5, 0, 0),
                 (-1.5, 0xFFFFFFFE, (1 << 64) - 2),
                 (-2.5, 0xFFFFFFFE, (1 << 64) - 2),
                 (2147483520.0, 0x7FFFFF80, 0x7FFFFF80),
                 (2147483648.0, 0x80000000, 0x80000000),
                 (-2147483648.0, 0x80000000,
                  (1 << 64) - (1 << 31)),
                 (-2147483904.0, 0x80000000,
                  (1 << 64) - 2147483904),
                 (4294967296.0, 0x80000000, 0x100000000),
                 (float(1 << 63) - float(1 << 40), 0x80000000,
                  (1 << 63) - (1 << 40)),
                 (float(1 << 63), 0x80000000, 1 << 63),
                 (-float(1 << 63), 0x80000000, 1 << 63),
                 (1e19, 0x80000000, 1 << 63),
                 (float("nan"), 0x80000000, 1 << 63),
                 (float("inf"), 0x80000000, 1 << 63),
                 (float("-inf"), 0x80000000, 1 << 63)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, want0, want1 in cases:
                    # dest preset all-ones: W0 zeroes upper bits;
                    # garbage above low 32 bits of source ignored
                    m = run(mod, W0,
                            {1: bits(value) | (0xDEADBEEF << 32)},
                            {0: (1 << 64) - 1})
                    self.assertEqual(m.regs[0], want0, value)
                    m = run(mod, W1, {1: bits(value)})
                    self.assertEqual(m.regs[0], want1, value)
                m = run(mod, HIGH1, {10: bits(123456789.0)})
                self.assertEqual(m.regs[11], 123456792)
                m = run(mod, MEM, {}, {1: 0x1000},
                        {0x1000: bits(42.9)})
                self.assertEqual(m.regs[0], 43)
                m = run(mod, MEM4, {}, {1: 0x1000},
                        {0x1000: bits(1.5), 0x1004: bits(5000000000.0)})
                self.assertEqual(m.regs[0], 5000000000)
                m = run(mod, ALIAS, {}, {1: 0x1000},
                        {0x1000: bits(42.9)})
                self.assertEqual(m.regs[1], 43)


if __name__ == "__main__":
    unittest.main()
