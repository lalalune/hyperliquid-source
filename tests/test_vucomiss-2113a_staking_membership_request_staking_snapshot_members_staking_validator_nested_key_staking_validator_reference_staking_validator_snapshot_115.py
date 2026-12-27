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


# vucomiss xmm1, xmm3 (canonical 2-byte VEX, VEX.vvvv=1111)
CASE = [0xC5, 0xF8, 0x2E, 0xCB]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


# Only the low dword of each operand is compared; upper
# dwords are garbage and no xmm register is written.  The
# fake machine presets every flag True, so OF/SF/AF clearing
# and each ZF/PF/CF outcome are all verified.
GARBAGE = [0xDEADBEEF, 0xDEADBEEF, 0xDEADBEEF]


def src(low):
    return pack32([low] + GARBAGE)


# (first low, second low, ZF, PF, CF) native vectors:
# greater, less, equal, signed zeros equal, QNaN/SNaN on
# either side unordered, inf cases, denormals.
VECTORS = [
    (0x40200000, 0x3FC00000, False, False, False),
    (0x3FC00000, 0x40200000, False, False, True),
    (0x3FC00000, 0x3FC00000, True, False, False),
    (0x00000000, 0x80000000, True, False, False),
    (0x80000000, 0x00000000, True, False, False),
    (0xFFC00001, 0x3F800000, True, True, True),
    (0x3F800000, 0xFFC00001, True, True, True),
    (0x7F800001, 0x3F800000, True, True, True),
    (0x3F800000, 0xFF800002, True, True, True),
    (0x7F800000, 0x7F800000, True, False, False),
    (0x7F800000, 0xFF800000, False, False, False),
    (0xFF800000, 0x7F800000, False, False, True),
    (0x00000001, 0x00000000, False, False, False),
    (0x00000000, 0x00000001, False, False, True),
]


def check(case, machine, zf, pf, cf):
    case.assertEqual((machine.zf, machine.pf, machine.cf),
                     (zf, pf, cf))
    case.assertEqual((machine.of, machine.sf, machine.af),
                     (False, False, False))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vucomiss", ("x", 1), ("x", 3), None, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x78, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0xF8, 0x2E, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vucomiss", ("x", 1), ("x", 3), None, 5))
                # vucomiss xmm9, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x78, 0x2E, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), None))
                # vucomiss xmm1, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xF8, 0x2E, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vucomiss", ("x", 1), "m", 16, None, 5))
                # vucomiss xmm1, [rax-16]
                row = dec(mod, [0xC5, 0xF8, 0x2E, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1, pp=66 vucomisd / F3 / F2 (C5 and C4),
                # m-mmmm 0F38/0F3A/none, opcode 2F vcomiss,
                # VEX.vvvv != 1111 (native #UD, register and
                # memory forms, C5 and C4), legacy 66/F3
                # prefix or REX before VEX, and the separate
                # EVEX form are rejected.
                for raw in ([0xC5, 0xFC, 0x2E, 0xCB],
                            [0xC5, 0xF9, 0x2E, 0xCB],
                            [0xC5, 0xFA, 0x2E, 0xCB],
                            [0xC5, 0xFB, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0x7C, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0x79, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0x7A, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0x7B, 0x2E, 0xCB],
                            [0xC4, 0xE2, 0x78, 0x2E, 0xCB],
                            [0xC4, 0xE3, 0x78, 0x2E, 0xCB],
                            [0xC4, 0xE0, 0x78, 0x2E, 0xCB],
                            [0xC5, 0xF8, 0x2F, 0xCB],
                            [0xC4, 0xE1, 0x78, 0x2F, 0xCB],
                            [0xC5, 0xE8, 0x2E, 0xCB],
                            [0xC5, 0xE8, 0x2E, 0x48, 0x10],
                            [0xC4, 0xE1, 0x68, 0x2E, 0xCB],
                            [0xC4, 0xE1, 0x68, 0x2E, 0x48, 0x10],
                            [0x66, 0xC5, 0xF8, 0x2E, 0xCB],
                            [0xF3, 0xC5, 0xF8, 0x2E, 0xCB],
                            [0x48, 0xC5, 0xF8, 0x2E, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x08, 0x2E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for left, right, zf, pf, cf in VECTORS:
                with self.subTest(mod=mod.__name__, op="vector",
                                  left=hex(left), right=hex(right)):
                    m = run(mod, CASE, {1: src(left), 3: src(right)})
                    check(self, m, zf, pf, cf)
                    # No xmm register is written.
                    self.assertEqual(m.xmm[1], src(left))
                    self.assertEqual(m.xmm[3], src(right))
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xF8, 0x2E, 0xCB],
                        {1: src(0x40200000), 3: src(0x3FC00000)})
                check(self, m, False, False, False)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x78, 0x2E, 0xCB],
                        {9: src(0x3FC00000), 11: src(0x40200000)})
                check(self, m, False, False, True)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Only the low 4 memory bytes are the source;
                # bytes after them are 0xFF garbage.
                m = run(mod, [0xC5, 0xF8, 0x2E, 0x48, 0x10],
                        {1: src(0x3FC00000)}, {0: 0x1000},
                        {0x1010: pack32([0x40200000, 0xFFFFFFFF,
                                         0xFFFFFFFF, 0xFFFFFFFF])})
                check(self, m, False, False, True)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xF8, 0x2E, 0x48, 0xF0],
                        {1: src(0x40200000)}, {0: 0x1000},
                        {0x0FF0: pack32([0x3FC00000, 0xFFFFFFFF,
                                         0xFFFFFFFF, 0xFFFFFFFF])})
                check(self, m, False, False, False)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vucomiss xmm1, xmm1: equal, and unordered
                # when the shared operand is NaN.
                m = run(mod, [0xC5, 0xF8, 0x2E, 0xC9],
                        {1: src(0x3FC00000)})
                check(self, m, True, False, False)
                m = run(mod, [0xC5, 0xF8, 0x2E, 0xC9],
                        {1: src(0x7F800001)})
                check(self, m, True, True, True)


if __name__ == "__main__":
    unittest.main()
