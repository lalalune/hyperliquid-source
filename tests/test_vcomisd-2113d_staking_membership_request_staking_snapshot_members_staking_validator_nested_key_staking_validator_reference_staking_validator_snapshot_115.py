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
    machine.cf = machine.zf = machine.sf = machine.of = True
    machine.pf = machine.af = True
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vcomisd xmm1, xmm3 (canonical 2-byte VEX, VEX.vvvv=1111)
CASE = [0xC5, 0xF9, 0x2F, 0xCB]


def packd(lo, hi):
    return lo | hi << 64


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def flags(m):
    return (m.cf, m.pf, m.af, m.zf, m.sf, m.of)


# (CF, PF, AF, ZF, SF, OF); run() presets every flag True, so
# each case also verifies OF/SF/AF clearing (native vectors).
LESS = (True, False, False, False, False, False)
EQUAL = (False, False, False, True, False, False)
GREATER = (False, False, False, False, False, False)
UNORDERED = (True, True, False, True, False, False)
UPPER = 0x1122334455667788
NEG_ZERO = 0x8000000000000000
POS_INF = 0x7FF0000000000000
NEG_INF = 0xFFF0000000000000
QNAN = 0x7FF8000000000001
SNAN = 0x7FF4000000000001


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcomisd", ("x", 1), ("x", 3),
                                  None, 4, 8))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x79, 0x2F, 0xCB],
                            [0xC4, 0xE1, 0xF9, 0x2F, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc,
                                      row.size),
                                     ("vcomisd", ("x", 1), ("x", 3),
                                      None, 5))
                # vcomisd xmm9, xmm11 (C4, VEX.R/VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x79, 0x2F, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), None))
                # vcomisd xmm1, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xF9, 0x2F, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vcomisd", ("x", 1), "m", 16,
                                  None, 5))
                # vcomisd xmm1, [rax-16]
                row = dec(mod, [0xC5, 0xF9, 0x2F, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1, pp none (vcomiss)/F3/F2 in C5 and C4
                # forms, m-mmmm 0F38/0F3A/none, opcode 2E
                # vucomisd (reg and mem), VEX.vvvv != 1111
                # (native #UD), legacy 66/F3 prefix or REX
                # before VEX, and the EVEX form are rejected.
                for raw in ([0xC5, 0xFD, 0x2F, 0xCB],
                            [0xC5, 0xF8, 0x2F, 0xCB],
                            [0xC5, 0xFA, 0x2F, 0xCB],
                            [0xC5, 0xFB, 0x2F, 0xCB],
                            [0xC4, 0xE1, 0x78, 0x2F, 0xCB],
                            [0xC4, 0xE1, 0x7A, 0x2F, 0xCB],
                            [0xC4, 0xE1, 0x7B, 0x2F, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x2F, 0xCB],
                            [0xC4, 0xE3, 0x79, 0x2F, 0xCB],
                            [0xC4, 0xE0, 0x79, 0x2F, 0xCB],
                            [0xC5, 0xF9, 0x2E, 0xCB],
                            [0xC5, 0xF9, 0x2E, 0x48, 0x10],
                            [0xC4, 0xE1, 0x79, 0x2E, 0xCB],
                            [0xC5, 0xF1, 0x2F, 0xCB],
                            [0xC5, 0x81, 0x2F, 0xCB],
                            [0xC4, 0xE1, 0x71, 0x2F, 0xCB],
                            [0x66, 0xC5, 0xF9, 0x2F, 0xCB],
                            [0xF3, 0xC5, 0xF9, 0x2F, 0xCB],
                            [0x48, 0xC5, 0xF9, 0x2F, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x2F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors; upper qwords are ignored and
            # neither operand is written.
            for name, left, right, expect in (
                    ("less", bits(1.0), bits(2.0), LESS),
                    ("equal", bits(2.0), bits(2.0), EQUAL),
                    ("greater", bits(3.0), bits(2.0), GREATER),
                    ("neg", bits(-2.0), bits(-1.0), LESS),
                    ("unord-qnan-src", bits(1.0), QNAN, UNORDERED),
                    ("unord-snan-dst", SNAN, bits(1.0), UNORDERED),
                    ("unord-snan-src", bits(1.0),
                     0xFFF4000000000003, UNORDERED),
                    ("negzero-poszero", NEG_ZERO, 0, EQUAL),
                    ("poszero-negzero", 0, NEG_ZERO, EQUAL),
                    ("neginf-inf", NEG_INF, POS_INF, LESS),
                    ("inf-inf", POS_INF, POS_INF, EQUAL),
                    ("denorm-zero", 1, 0, GREATER)):
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, CASE,
                            {1: packd(left, UPPER),
                             3: packd(right, 0x9999999999999999)})
                    self.assertEqual(flags(m), expect)
                    self.assertEqual(m.xmm[1], packd(left, UPPER))
                    self.assertEqual(
                        m.xmm[3], packd(right, 0x9999999999999999))
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xF9, 0x2F, 0xCB],
                        {1: packd(bits(1.0), UPPER),
                         3: packd(bits(2.0), 0)})
                self.assertEqual(flags(m), LESS)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x79, 0x2F, 0xCB],
                        {9: packd(bits(3.0), UPPER),
                         11: packd(bits(2.0), 0)})
                self.assertEqual(flags(m), GREATER)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Memory source is the low qword only; the
                # qword above it in memory is not read.
                m = run(mod, [0xC5, 0xF9, 0x2F, 0x48, 0x10],
                        {1: packd(bits(1.0), UPPER)}, {0: 0x1000},
                        {0x1010: packd(bits(2.0),
                                       0xFEEDFACE12345678)})
                self.assertEqual(flags(m), LESS)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xF9, 0x2F, 0x48, 0xF0],
                        {1: packd(bits(2.0), UPPER)}, {0: 0x1000},
                        {0x0FF0: packd(bits(2.0),
                                       0xFEEDFACE12345678)})
                self.assertEqual(flags(m), EQUAL)
            with self.subTest(mod=mod.__name__, op="mem-qnan"):
                m = run(mod, [0xC5, 0xF9, 0x2F, 0x48, 0x10],
                        {1: packd(bits(1.0), UPPER)}, {0: 0x1000},
                        {0x1010: packd(QNAN, 0xFEEDFACE12345678)})
                self.assertEqual(flags(m), UNORDERED)
            with self.subTest(mod=mod.__name__, op="same-reg"):
                # vcomisd xmm1, xmm1
                m = run(mod, [0xC5, 0xF9, 0x2F, 0xC9],
                        {1: packd(bits(1.5), UPPER)})
                self.assertEqual(flags(m), EQUAL)


if __name__ == "__main__":
    unittest.main()
