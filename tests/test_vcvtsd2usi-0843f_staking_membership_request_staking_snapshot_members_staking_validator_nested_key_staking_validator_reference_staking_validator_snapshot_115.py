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


# vcvtsd2usi eax, xmm1 (W0) / rax, xmm1 (W1)
W0 = [0x62, 0xF1, 0x7F, 0x08, 0x79, 0xC1]
W1 = [0x62, 0xF1, 0xFF, 0x08, 0x79, 0xC1]
# vcvtsd2usi r11d/r11, xmm10 (high registers)
HIGH0 = [0x62, 0x51, 0x7F, 0x08, 0x79, 0xDA]
HIGH1 = [0x62, 0x51, 0xFF, 0x08, 0x79, 0xDA]
# vcvtsd2usi eax, [rcx] / rax, [rcx+8] (disp8 scaled by 8)
MEM = [0x62, 0xF1, 0x7F, 0x08, 0x79, 0x01]
MEM8 = [0x62, 0xF1, 0xFF, 0x08, 0x79, 0x41, 0x01]
# vcvtsd2usi eax, [rcx+r8] (EVEX.X SIB index extension)
SIB = [0x62, 0xB1, 0x7F, 0x08, 0x79, 0x04, 0x01]


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, W0)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vcvtsd2usi", ("r", 0), ("x", 1), 6, 4))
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
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.size, row.width),
                                 (("m", 1, None, 1, 8, False), 7, 8))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # writemask/z (native #UD), EVEX.b SAE and
                # L'L != 00 (native-valid, unsupported), pp
                # none/66/F3 (other conversions), m-mmmm
                # 00/0F38/0F3A, EVEX.vvvv != 1111, EVEX.V'
                # = 0, EVEX.R' = 0, EVEX.X = 0 with mod=3
                # (source xmm16+), opcode 78 (truncating
                # form), legacy prefix or REX before EVEX,
                # and the VEX form
                for raw in ([0x62, 0xF1, 0x7F, 0x09, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x88, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x89, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x18, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x18, 0x79, 0x01],
                            [0x62, 0xF1, 0x7F, 0x28, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x48, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x68, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7C, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7D, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x79, 0xC1],
                            [0x62, 0xF0, 0x7F, 0x08, 0x79, 0xC1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x79, 0xC1],
                            [0x62, 0xF3, 0x7F, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0x77, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x00, 0x79, 0xC1],
                            [0x62, 0xE1, 0x7F, 0x08, 0x79, 0xC1],
                            [0x62, 0xB1, 0x7F, 0x08, 0x79, 0xC1],
                            [0x62, 0xF1, 0x7F, 0x08, 0x78, 0xC1],
                            [0xF2, 0x62, 0xF1, 0x7F, 0x08, 0x79, 0xC1],
                            [0x48, 0x62, 0xF1, 0x7F, 0x08, 0x79, 0xC1],
                            [0xC5, 0xFB, 0x79, 0xC1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: round-to-nearest-even ties,
        # -0.4 -> 0 but -0.6 indefinite, all-ones for
        # NaN/inf/out-of-range at both widths
        cases = [(0.0, 0, 0), (0.4, 0, 0), (0.5, 0, 0),
                 (1.5, 2, 2), (2.5, 2, 2), (3.5, 4, 4),
                 (2.9, 3, 3), (-0.4, 0, 0), (-0.5, 0, 0),
                 (-0.6, 0xFFFFFFFF, (1 << 64) - 1),
                 (-1.5, 0xFFFFFFFF, (1 << 64) - 1),
                 (4294967295.0, 0xFFFFFFFF, 0xFFFFFFFF),
                 (4294967295.5, 0xFFFFFFFF, 0x100000000),
                 (4294967296.0, 0xFFFFFFFF, 0x100000000),
                 (2147483648.0, 0x80000000, 0x80000000),
                 (1e19, 0xFFFFFFFF, 0x8AC7230489E80000),
                 (float(1 << 64) - 2048.0, 0xFFFFFFFF,
                  0xFFFFFFFFFFFFF800),
                 (float(1 << 64), 0xFFFFFFFF, (1 << 64) - 1),
                 (float("nan"), 0xFFFFFFFF, (1 << 64) - 1),
                 (float("inf"), 0xFFFFFFFF, (1 << 64) - 1),
                 (float("-inf"), 0xFFFFFFFF, (1 << 64) - 1)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, want0, want1 in cases:
                    # dest preset all-ones: W0 zeroes upper bits
                    m = run(mod, W0, {1: bits(value)}, {0: (1 << 64) - 1})
                    self.assertEqual(m.regs[0], want0, value)
                    m = run(mod, W1, {1: bits(value)})
                    self.assertEqual(m.regs[0], want1, value)
                m = run(mod, HIGH1, {10: bits(123456789.9)})
                self.assertEqual(m.regs[11], 123456790)
                m = run(mod, MEM, {}, {1: 0x1000}, {0x1000: bits(42.9)})
                self.assertEqual(m.regs[0], 43)
                m = run(mod, MEM8, {}, {1: 0x1000},
                        {0x1000: bits(1.5), 0x1008: bits(5000000000.9)})
                self.assertEqual(m.regs[0], 5000000001)


if __name__ == "__main__":
    unittest.main()
