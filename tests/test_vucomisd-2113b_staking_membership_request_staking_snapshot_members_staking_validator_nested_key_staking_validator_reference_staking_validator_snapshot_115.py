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


# vucomisd xmm1, xmm3 (canonical 2-byte VEX, vvvv=1111)
CASE = [0xC5, 0xF9, 0x2E, 0xCB]


def packd(lo, hi):
    return lo | hi << 64


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


UPPER = 0x1122334455667788
OLD_UPPER = 0xAABBCCDDEEFF0011
S1 = packd(bits(5.5), UPPER)
S2 = packd(bits(2.0), 0x9999999999999999)
EXPECT = packd(bits(7.5), UPPER)
NEG_ZERO = 0x8000000000000000
POS_INF = 0x7FF0000000000000
NEG_INF = 0xFFF0000000000000
INDEFINITE = 0xFFF8000000000000
DBL_MAX = bits(1.7976931348623157e308)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vucomisd", ("x", 1), ("x", 3), None, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x79, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0xF9, 0x2E, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vucomisd", ("x", 1), ("x", 3), None, 5))
                # vucomisd xmm9, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x79, 0x2E, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), None))
                # vucomisd xmm1, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xF9, 0x2E, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vucomisd", ("x", 1), "m", 16, None, 5))
                # vucomisd xmm1, [rax-16]
                row = dec(mod, [0xC5, 0xF9, 0x2E, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1, pp none (vucomiss)/F3/F2 in C5 and
                # C4 forms, m-mmmm 0F38/0F3A/none, opcode
                # 2F vcomisd, VEX.vvvv != 1111 (native
                # #UD), legacy 66/F3 prefix or REX before
                # VEX, and the EVEX form are rejected.
                for raw in ([0xC5, 0xFD, 0x2E, 0xCB],
                            [0xC5, 0xF8, 0x2E, 0xCB],
                            [0xC5, 0xFA, 0x2E, 0xCB],
                            [0xC5, 0xFB, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0x78, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0x7A, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0x7B, 0x2E, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x2E, 0xCB],
                            [0xC4, 0xE3, 0x79, 0x2E, 0xCB],
                            [0xC4, 0xE0, 0x79, 0x2E, 0xCB],
                            [0xC5, 0xF9, 0x2F, 0xCB],
                            [0xC5, 0xE9, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x2E, 0xCB],
                            [0x66, 0xC5, 0xF9, 0x2E, 0xCB],
                            [0xF3, 0xC5, 0xF9, 0x2E, 0xCB],
                            [0x48, 0xC5, 0xF9, 0x2E, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x08, 0x2E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        def flags(m):
            return (m.zf, m.pf, m.cf, m.of, m.sf, m.af)

        def preset(mod, raw, xmm, regs=None, mem=None):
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

        LESS = (False, False, True, False, False, False)
        EQUAL = (True, False, False, False, False, False)
        GREATER = (False, False, False, False, False, False)
        UNORDERED = (True, True, True, False, False, False)
        one = packd(bits(1.0), UPPER)
        two = packd(bits(2.0), 0x9999999999999999)
        for mod in MODS:
            # Native vectors, all six flags preset True
            # before each compare so cleared OF/SF/AF are
            # observed, not assumed.  No xmm is written.
            for name, left, right, expect in (
                    ("less", one, two, LESS),
                    ("equal", two, two, EQUAL),
                    ("greater", two, one, GREATER),
                    ("pos-zero-neg-zero", packd(0, UPPER),
                     packd(NEG_ZERO, 0), EQUAL),
                    ("neg-zero-pos-zero", packd(NEG_ZERO, UPPER),
                     packd(0, 0), EQUAL),
                    ("qnan-src1", packd(0x7FF8000000000001, UPPER),
                     one, UNORDERED),
                    ("qnan-src2", one,
                     packd(0xFFF8000000000002, 0), UNORDERED),
                    ("snan-src1", packd(0x7FF4000000000001, UPPER),
                     one, UNORDERED),
                    ("snan-src2", one,
                     packd(0xFFF0000000000002, 0), UNORDERED),
                    ("inf-greater", packd(POS_INF, UPPER),
                     packd(DBL_MAX, 0), GREATER),
                    ("neg-inf-less", packd(NEG_INF, UPPER),
                     packd(DBL_MAX | NEG_ZERO, 0), LESS),
                    ("denormal-greater", packd(1, UPPER),
                     packd(0, 0), GREATER)):
                with self.subTest(mod=mod.__name__, op=name):
                    m = preset(mod, CASE, {1: left, 3: right})
                    self.assertEqual(flags(m), expect)
                    self.assertEqual(m.xmm[1], left)
                    self.assertEqual(m.xmm[3], right)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = preset(mod, [0xC4, 0xE1, 0xF9, 0x2E, 0xCB],
                           {1: one, 3: two})
                self.assertEqual(flags(m), LESS)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = preset(mod, [0xC4, 0x41, 0x79, 0x2E, 0xCB],
                           {9: two, 11: one})
                self.assertEqual(flags(m), GREATER)
                self.assertEqual(m.xmm[9], two)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Memory source is the low qword only; the
                # qword above it in memory is not read.
                m = preset(mod, [0xC5, 0xF9, 0x2E, 0x48, 0x10],
                           {1: one}, {0: 0x1000},
                           {0x1010: packd(bits(2.0),
                                          0xFEEDFACE12345678)})
                self.assertEqual(flags(m), LESS)
                self.assertEqual(m.xmm[1], one)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = preset(mod, [0xC5, 0xF9, 0x2E, 0x48, 0xF0],
                           {1: two}, {0: 0x1000},
                           {0x0FF0: packd(bits(2.0),
                                          0xFEEDFACE12345678)})
                self.assertEqual(flags(m), EQUAL)

if __name__ == "__main__":
    unittest.main()
