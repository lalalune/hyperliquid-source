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


# vpmovusqd xmm1, xmm2 / vpmovsqd xmm1, xmm2 (EVEX.128)
CASE_US = [0x62, 0xF2, 0x7E, 0x08, 0x15, 0xD1]
CASE_SQ = [0x62, 0xF2, 0x7E, 0x08, 0x25, 0xD1]
# vpmovusqd xmm11, xmm10 (high registers)
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x15, 0xD3]
# vpmovusqd qword [rcx], xmm2 and vpmovsqd qword [rcx+8], xmm2
# (disp8 scaled by 8)
MEM = [0x62, 0xF2, 0x7E, 0x08, 0x15, 0x11]
MEM8 = [0x62, 0xF2, 0x7E, 0x08, 0x25, 0x51, 0x01]

MASK64 = (1 << 64) - 1
ALL_ONES = (1 << 128) - 1


def src(low, high):
    return (low & MASK64) | (high & MASK64) << 64


# Native vectors (low qword, high qword) -> low 64 bits of dest,
# upper 64 bits zeroed
VECTORS = [
    (src(0, 0), 0, 0),
    (src(-1, -5), 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFBFFFFFFFF),
    (src(1, 0xFFFFFFFF), 0xFFFFFFFF00000001, 0x7FFFFFFF00000001),
    (src(0x100000000, 0x7FFFFFFFFFFFFFFF),
     0xFFFFFFFFFFFFFFFF, 0x7FFFFFFF7FFFFFFF),
    (src(2147483647, -2147483648), 0xFFFFFFFF7FFFFFFF, 0x800000007FFFFFFF),
    (src(2147483648, -2147483649), 0xFFFFFFFF80000000, 0x800000007FFFFFFF),
    (src(-9223372036854775808, 1234567890123),
     0xFFFFFFFFFFFFFFFF, 0x7FFFFFFF80000000),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_US)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vpmovusqd", ("x", 1), ("x", 2), 6))
                row = dec(mod, CASE_SQ)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsqd", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, MEM)
                self.assertEqual(row.a, ("m", 1, None, 1, 0, False))
                self.assertEqual(row.b, ("x", 2))
                row = dec(mod, MEM8)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 8, False), 7))
                # L'L=01/10, pp none/66/F2, m-mmmm 0F/0F3A,
                # EVEX.W=1, EVEX.vvvv != 1111, EVEX.V'=0,
                # z with aaa=0, writemask aaa=1 (unsupported),
                # EVEX.b, EVEX.R'=0 (source xmm16+), other
                # opcode, legacy prefix or REX before EVEX,
                # and the VEX form
                for raw in ([0x62, 0xF2, 0x7E, 0x28, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x15, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x15, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x15, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x15, 0xD1],
                            [0x62, 0xF2, 0x76, 0x08, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x15, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x15, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x35, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x15, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x15, 0xD1],
                            [0xC4, 0xE2, 0x7E, 0x15, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for source, expect_us, expect_sq in VECTORS:
                with self.subTest(mod=mod.__name__, source=hex(source)):
                    m = run(mod, CASE_US, {1: ALL_ONES, 2: source})
                    self.assertEqual(m.xmm[1], expect_us)
                    self.assertEqual(m.xmm[2], source)
                    m = run(mod, CASE_SQ, {1: ALL_ONES, 2: source})
                    self.assertEqual(m.xmm[1], expect_sq)
            with self.subTest(mod=mod.__name__, op="mem"):
                source, expect_us, expect_sq = VECTORS[2]
                m = run(mod, MEM, {2: source}, {1: 0x1000},
                        {0x1000: ALL_ONES})
                self.assertEqual(m.memory.read(0x1000, 8), expect_us)
                self.assertEqual(m.memory.read(0x1008, 8),
                                 0xFFFFFFFFFFFFFFFF)
                m = run(mod, MEM8, {2: source}, {1: 0x1000},
                        {0x1000: ALL_ONES})
                self.assertEqual(m.memory.read(0x1008, 8), expect_sq)
                self.assertEqual(m.memory.read(0x1000, 8),
                                 0xFFFFFFFFFFFFFFFF)
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                source, expect_us, expect_sq = VECTORS[4]
                m = run(mod, HIGH, {10: source, 11: ALL_ONES})
                self.assertEqual(m.xmm[11], expect_us)
                # vpmovsqd xmm1, xmm1: dest aliases source
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x25, 0xC9],
                        {1: source})
                self.assertEqual(m.xmm[1], expect_sq)


if __name__ == "__main__":
    unittest.main()
