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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine



# masked vreduceps xmm1{k2}, xmm3, imm8
def base(imm, z=0):
    return [0x62, 0xF3, 0x7D, 0x0A | (z << 7), 0x56, 0xCB, imm]



HIGH = [0x62, 0x53, 0x7D, 0x0F, 0x56, 0xCB, 9]  # xmm9{k7}, xmm11, 9
MEM = [0x62, 0xF3, 0x7D, 0x0A, 0x56, 0x08, 1]  # xmm1{k2}, [rax], 1
MEM16 = [0x62, 0xF3, 0x7D, 0x0A, 0x56, 0x48, 0x01, 2]  # xmm1{k2}, [rax+16], 2
SIB = [0x62, 0xB3, 0x7D, 0x0A, 0x56, 0x0C, 0x01, 4]  # xmm1{k2}, [rcx+r8], 4
ALIAS = [0x62, 0xF3, 0x7D, 0x0A, 0x56, 0xC9, 0]  # xmm1{k2}, xmm1, 0


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<I", struct.pack("<f", value))[0] << (32 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


OLD = pack_bits([0x11111111, 0x22222222, 0x33333333, 0x44444444])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vreduceps", ("x", 1), ("x", 3), 2 << 8, 7, 16))
                row = dec(mod, base(25, z=1))
                self.assertEqual(row.cc, 25 | (2 << 8) | (1 << 11))
                row = dec(mod, [0x62, 0xF3, 0x7D, 0x09, 0x56, 0xCB, 0])
                self.assertEqual(row.cc, 1 << 8)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9 | (7 << 8)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 1 | (2 << 8)))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | (2 << 8), 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 4 | (2 << 8)))
                # unmasked, z without mask, EVEX.b,
                # vvvv != 1111, pp none/F3/F2, W=1
                # (vreducepd), m-mmmm 00/0F/0F38,
                # opcode 57 (vreducess), dest/src
                # xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF3, 0x7D, 0x08, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x88, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x1A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x2A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x4A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x6A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x02, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x75, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x05, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7C, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7E, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7F, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xE3, 0x7D, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xB3, 0x7D, 0x0A, 0x56, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0x7D, 0x0A, 0x56, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x7D, 0x0A, 0x56, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: dest = src - round(src)
        src_b = pack([1.25, 1.75, 2.5, -1.5])
        cases_b = [(0, [0.25, -0.25, 0.5, 0.5]),
                   (1, [0.25, 0.75, 0.5, 0.5]),
                   (2, [-0.75, -0.25, -0.5, -0.5]),
                   (3, [0.25, 0.75, 0.5, -0.5]),
                   (4, [0.25, -0.25, 0.5, 0.5]),
                   (7, [0.25, -0.25, 0.5, 0.5]),
                   (8, [0.25, -0.25, 0.5, 0.5]),
                   (9, [0.25, 0.75, 0.5, 0.5]),
                   (12, [0.25, -0.25, 0.5, 0.5])]
        src_c = pack([0.75, 1.0, 1.5, 2.0])
        cases_c = [(0, [0xBE800000, 0, 0xBF000000, 0]),
                   (1, [0x3F400000, 0x80000000, 0x3F000000, 0x80000000]),
                   (2, [0xBE800000, 0, 0xBF000000, 0]),
                   (3, [0x3F400000, 0, 0x3F000000, 0])]
        src_e = pack([1.375, 1.625, -1.375, 0.1])
        cases_e = [(0x10, [0xBE000000, 0x3E000000, 0x3E000000, 0x3DCCCCCD]),
                   (0x11, [0x3EC00000, 0x3E000000, 0x3E000000, 0x3DCCCCCD]),
                   (0x12, [0xBE000000, 0xBEC00000, 0xBEC00000, 0xBECCCCCC]),
                   (0x13, [0x3EC00000, 0x3E000000, 0xBEC00000, 0x3DCCCCCD]),
                   (0x14, [0xBE000000, 0x3E000000, 0x3E000000, 0x3DCCCCCD]),
                   (0x18, [0xBE000000, 0x3E000000, 0x3E000000, 0x3DCCCCCD]),
                   (0x20, [0xBE000000, 0x3E000000, 0x3E000000, 0x3DCCCCCD]),
                   (0x21, [0x3E000000, 0x3E000000, 0x3E000000, 0x3DCCCCCD]),
                   (0x30, [0, 0, 0, 0xBCCCCCCC]),
                   (0x80, [0, 0, 0, 0xBACCCCC0]),
                   (0x81, [0x80000000, 0x80000000, 0x80000000, 0x3B1999A0]),
                   (0xF0, [0, 0, 0, 0xB6CCC000]),
                   (0xF1, [0x80000000, 0x80000000, 0x80000000, 0x37CCD000]),
                   (0xFF, [0, 0, 0, 0xB6CCC000]),
                   (0x0C, [0x3EC00000, 0xBEC00000, 0xBEC00000, 0x3DCCCCCD])]
        src_f = pack([100.7, -100.7, 8388609.0, 16777216.0])
        cases_f = [(0x10, [0x3E4CCC00, 0xBE4CCC00, 0, 0]),
                   (0x11, [0x3E4CCC00, 0x3E999A00, 0x80000000, 0x80000000]),
                   (0xF0, [0xB7800000, 0x37800000, 0, 0]),
                   (0xF1, [0x37800000, 0x37800000, 0x80000000, 0x80000000])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases_b:
                    m = run(mod, base(imm), {3: src_b, 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                for imm, want in cases_c:
                    m = run(mod, base(imm), {3: src_c})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                for imm, want in cases_e:
                    m = run(mod, base(imm), {3: src_e})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                for imm, want in cases_f:
                    m = run(mod, base(imm), {3: src_f})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                # Exact integers: zero sign is -0 only
                # in floor mode, +0 otherwise
                src_a = pack([3.0, 5.0, -3.0, 6.0])
                m = run(mod, base(0), {3: src_a})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(1), {3: src_a})
                self.assertEqual(m.xmm[1], pack_bits([0x80000000] * 4))
                m = run(mod, base(2), {3: src_a})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(3), {3: src_a})
                self.assertEqual(m.xmm[1], 0)
                # SNaN quieted, QNaN preserved, inf -> +0
                # in every mode including floor
                sp = pack_bits([0x7F800001, 0x7FC00001, 0x7F800000, 0xFF800000])
                for imm in (0, 1, 2, 3, 0xF1):
                    m = run(mod, base(imm), {3: sp})
                    self.assertEqual(m.xmm[1], pack_bits(
                        [0x7FC00001, 0x7FC00001, 0, 0]), imm)
                neg = pack_bits([0xFF800001, 0xFFC00001, 0x00400000, 0x7F7FFFFF])
                m = run(mod, base(0), {3: neg})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFC00001, 0xFFC00001, 0x00400000, 0]))
                m = run(mod, base(1), {3: neg})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFC00001, 0xFFC00001, 0x00400000, 0x80000000]))
                # Signed zero and denormals
                z = pack_bits([0x00000000, 0x80000000, 0x00000001, 0x007FFFFF])
                m = run(mod, base(0), {3: z})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0, 0x00000001, 0x007FFFFF]))
                m = run(mod, base(1), {3: z})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x80000000, 0x80000000, 0x00000001, 0x007FFFFF]))
                m = run(mod, base(2), {3: z})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0, 0xBF7FFFFF, 0xBF7FFFFF]))
                m = run(mod, base(3), {3: z})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0, 0x00000001, 0x007FFFFF]))
                g = pack_bits([0x80000001, 0x807FFFFF, 0xBF000000, 0x3F000000])
                m = run(mod, base(1), {3: g})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F7FFFFF, 0x3F7FFFFF, 0x3F000000, 0x3F000000]))
                m = run(mod, base(0), {3: g})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x80000001, 0x807FFFFF, 0xBF000000, 0x3F000000]))
                m = run(mod, HIGH, {11: src_b})
                self.assertEqual(m.xmm[9], pack([0.25, 0.75, 0.5, 0.5]))
                m = run(mod, MEM, {}, {0: 0x1000}, {0x1000: src_b})
                self.assertEqual(m.xmm[1], pack([0.25, 0.75, 0.5, 0.5]))
                m = run(mod, MEM16, {}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5, 9.5, 9.5]),
                         0x1010: src_b})
                self.assertEqual(m.xmm[1], pack([-0.75, -0.25, -0.5, -0.5]))
                m = run(mod, ALIAS, {1: src_b})
                self.assertEqual(m.xmm[1], pack([0.25, -0.25, 0.5, 0.5]))
                # Per-element writemask (native vectors):
                # inactive SNaN/inf lanes are untouched
                sp2 = pack_bits([0x3FA00000, 0x7F800001,
                                 0x7F800000, 0xBFC00000])
                for raw, kval, want in (
                        (base(0), 0x05, [0x3E800000, 0x22222222, 0, 0x44444444]),
                        (base(0, z=1), 0x05, [0x3E800000, 0, 0, 0]),
                        (base(0), 0x0A, [0x11111111, 0x7FC00001, 0x33333333, 0x3F000000]),
                        (base(0, z=1), 0x0A, [0, 0x7FC00001, 0, 0x3F000000]),
                        (base(0), 0, [0x11111111, 0x22222222, 0x33333333, 0x44444444]),
                        (base(0, z=1), 0, [0, 0, 0, 0]),
                        (base(0), 0xF0, [0x11111111, 0x22222222, 0x33333333, 0x44444444]),
                        (base(0), 0xFFFF, [0x3E800000, 0x7FC00001, 0, 0x3F000000])):
                    m = run(mod, raw, {3: sp2, 1: OLD}, k={2: kval})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, kval))
                ints = pack([3.0, 5.0, -3.0, 6.0])
                m = run(mod, base(1), {3: ints, 1: OLD}, k={2: 0x0A})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x11111111, 0x80000000, 0x33333333, 0x80000000]))
                m = run(mod, base(1, z=1), {3: ints, 1: OLD}, k={2: 0x0A})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0x80000000, 0, 0x80000000]))
                # Partial mask over every rounding case set:
                # lanes 0,2 active, 1,3 keep old / zero
                for imm, want in cases_b:
                    active = pack(want)
                    m = run(mod, base(imm), {3: src_b, 1: OLD}, k={2: 0x05})
                    self.assertEqual(m.xmm[1], pack_bits(
                        [(active >> 0) & 0xFFFFFFFF, 0x22222222,
                         (active >> 64) & 0xFFFFFFFF, 0x44444444]), imm)
                    m = run(mod, base(imm, z=1), {3: src_b, 1: OLD},
                            k={2: 0x05})
                    self.assertEqual(m.xmm[1], pack_bits(
                        [(active >> 0) & 0xFFFFFFFF, 0,
                         (active >> 64) & 0xFFFFFFFF, 0]), imm)
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: sp2}, k={2: 0x05})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3E800000, 0x22222222, 0, 0x44444444]))
                m = run(mod, ALIAS, {1: sp2}, k={2: 0x05})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3E800000, 0x7F800001, 0, 0xBFC00000]))
                m = run(mod, [0x62, 0xF3, 0x7D, 0x8A, 0x56, 0xC9, 0],
                        {1: sp2}, k={2: 0x05})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3E800000, 0, 0, 0]))
                m = run(mod, HIGH, {11: sp2, 9: OLD}, k={7: 0x0A})
                self.assertEqual(m.xmm[9], pack_bits(
                    [0x11111111, 0x7FC00001, 0x33333333, 0x3F000000]))


if __name__ == "__main__":
    unittest.main()
