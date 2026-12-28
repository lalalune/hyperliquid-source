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



# vreducepd xmm1{k2}, xmm3, imm8
def base(imm):
    return [0x62, 0xF3, 0xFD, 0x0A, 0x56, 0xCB, imm]


ZERO = [0x62, 0xF3, 0xFD, 0x8A, 0x56, 0xCB, 0]  # xmm1{k2}{z}, xmm3, 0


HIGH = [0x62, 0x53, 0xFD, 0x0F, 0x56, 0xCB, 25]  # xmm9{k7}, xmm11, 25
MEM = [0x62, 0xF3, 0xFD, 0x0A, 0x56, 0x08, 1]  # xmm1{k2}, [rax], 1
MEM16 = [0x62, 0xF3, 0xFD, 0x0A, 0x56, 0x48, 0x01, 2]  # [rax+16], 2
SIB = [0x62, 0xB3, 0xFD, 0x0A, 0x56, 0x0C, 0x01, 4]  # [rcx+r8], 4
ALIAS = [0x62, 0xF3, 0xFD, 0x0A, 0x56, 0xC9, 0]  # xmm1{k2}, xmm1, 0


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vreducepd", ("x", 1), ("x", 3), 2 << 8, 7, 16))
                row = dec(mod, ZERO)
                self.assertEqual(row.cc, (2 << 8) | (1 << 11))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 25 | (7 << 8)))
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
                # L'L != 00, V'=0,
                # vvvv != 1111, pp none/F3/F2, W=0
                # (vreduceps), m-mmmm 00/0F/0F38,
                # opcode 57 (vreducesd), dest/src
                # xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF3, 0xFD, 0x08, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x88, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x1A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x2A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x4A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x6A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x00, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xF5, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x85, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFC, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFE, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFF, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x57, 0xCB, 0],
                            [0x62, 0xE3, 0xFD, 0x0A, 0x56, 0xCB, 0],
                            [0x62, 0xB3, 0xFD, 0x0A, 0x56, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0xFD, 0x0A, 0x56, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0xFD, 0x0A, 0x56, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, src [3.7, -3.7]
        src = pack([3.7, -3.7])
        cases = [(0, [0xBFD3333333333330, 0x3FD3333333333330]),
                 (1, [0x3FE6666666666668, 0x3FD3333333333330]),
                 (2, [0xBFD3333333333330, 0xBFE6666666666668]),
                 (3, [0x3FE6666666666668, 0xBFE6666666666668]),
                 (4, [0xBFD3333333333330, 0x3FD3333333333330]),
                 (7, [0xBFD3333333333330, 0x3FD3333333333330]),
                 (9, [0x3FE6666666666668, 0x3FD3333333333330]),
                 (16, [0x3FC99999999999A0, 0xBFC99999999999A0]),
                 (17, [0x3FC99999999999A0, 0x3FD3333333333330]),
                 (18, [0xBFD3333333333330, 0xBFC99999999999A0]),
                 (32, [0xBFA9999999999980, 0x3FA9999999999980]),
                 (64, [0x3F89999999999A00, 0xBF89999999999A00]),
                 (240, [0xBEE9999999980000, 0x3EE9999999980000]),
                 (255, [0xBEE9999999980000, 0x3EE9999999980000])]
        src_b = pack([100.3, 0.4])
        cases_b = [(0, [0x3FD3333333333300, 0x3FD999999999999A]),
                   (2, [0xBFE6666666666680, 0xBFE3333333333333]),
                   (16, [0xBFC9999999999A00, 0xBFB9999999999998])]
        # Ties [2.5, 3.5]: nearest even, exact zero sign
        src_c = pack([2.5, 3.5])
        cases_c = [(0, [0x3FE0000000000000, 0xBFE0000000000000]),
                   (1, [0x3FE0000000000000, 0x3FE0000000000000]),
                   (2, [0xBFE0000000000000, 0xBFE0000000000000]),
                   (3, [0x3FE0000000000000, 0x3FE0000000000000]),
                   (16, [0, 0]),
                   (17, [0x8000000000000000, 0x8000000000000000]),
                   (18, [0, 0])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases:
                    m = run(mod, base(imm), {3: src, 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                for imm, want in cases_b:
                    m = run(mod, base(imm), {3: src_b})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                for imm, want in cases_c:
                    m = run(mod, base(imm), {3: src_c})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                # SNaN quieted, QNaN and negative NaN
                # preserved, signed inf gives +0
                sp = pack_bits([0x7FF0000000000001, 0xFFF8000000000001])
                m = run(mod, base(0), {3: sp})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF8000000000001, 0xFFF8000000000001]))
                inf = pack_bits([0x7FF0000000000000, 0xFFF0000000000000])
                for imm in (0, 1, 2, 16):
                    m = run(mod, base(imm), {3: inf})
                    self.assertEqual(m.xmm[1], 0, imm)
                # Signed zero: -0 only toward -inf
                z = pack_bits([0, 0x8000000000000000])
                m = run(mod, base(0), {3: z})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(1), {3: z})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x8000000000000000, 0x8000000000000000]))
                m = run(mod, base(2), {3: z})
                self.assertEqual(m.xmm[1], 0)
                # Denormals exact; toward +inf the
                # subtraction rounds in that mode
                den = pack_bits([1, 0x000FFFFFFFFFFFFF])
                m = run(mod, base(0), {3: den})
                self.assertEqual(m.xmm[1], den)
                m = run(mod, base(2), {3: den})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xBFEFFFFFFFFFFFFF, 0xBFEFFFFFFFFFFFFF]))
                m = run(mod, base(18), {3: den})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xBFDFFFFFFFFFFFFF, 0xBFDFFFFFFFFFFFFF]))
                # Large values: exact integer remainder,
                # -0 toward -inf
                big = pack_bits([0x7FEFFFFFFFFFFFFF,
                                 struct.unpack("<Q", struct.pack("<d", 1e20))[0]])
                m = run(mod, base(0), {3: big})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(1), {3: big})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x8000000000000000, 0x8000000000000000]))
                m = run(mod, HIGH, {11: src})
                self.assertEqual(m.xmm[9], pack_bits(
                    [0x3FC99999999999A0, 0x3FD3333333333330]))
                m = run(mod, MEM, {}, {0: 0x1000}, {0x1000: src})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3FE6666666666668, 0x3FD3333333333330]))
                m = run(mod, MEM16, {}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5]), 0x1010: src})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xBFD3333333333330, 0xBFE6666666666668]))
                m = run(mod, ALIAS, {1: src})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xBFD3333333333330, 0x3FD3333333333330]))
                # Per-element writemask, native vectors:
                # old dest kept merging / zeroed zeroing
                old = pack_bits([0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF])
                red = [0xBFD3333333333330, 0x3FD3333333333330]
                for kval, want in [(0, [0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF]),
                                   (1, [red[0], 0x0123456789ABCDEF]),
                                   (2, [0xDEADBEEFCAFEBABE, red[1]]),
                                   (3, red), (0xFF, red),
                                   (0xFE, [0xDEADBEEFCAFEBABE, red[1]])]:
                    m = run(mod, base(0), {3: src, 1: old}, k={2: kval})
                    self.assertEqual(m.xmm[1], pack_bits(want), kval)
                for kval, want in [(0, [0, 0]), (1, [red[0], 0]),
                                   (2, [0, red[1]]), (3, red),
                                   (0xFE, [0, red[1]])]:
                    m = run(mod, ZERO, {3: src, 1: old}, k={2: kval})
                    self.assertEqual(m.xmm[1], pack_bits(want), kval)
                # SNaN/inf lanes inactive keep old merging
                m = run(mod, base(0), {3: sp, 1: old}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF8000000000001, 0x0123456789ABCDEF]))
                m = run(mod, base(0), {3: pack_bits(
                    [0x7FF0000000000001, 0x7FF0000000000000]), 1: old}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xDEADBEEFCAFEBABE, 0]))
                # Alias merging: inactive lane keeps src element
                m = run(mod, ALIAS, {1: src}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [red[0], 0xC00D99999999999A]))
                m = run(mod, ALIAS, {1: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x400D99999999999A, red[1]]))
                # Masked memory source, k bit1 only
                m = run(mod, MEM, {1: old}, {0: 0x1000}, {0x1000: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xDEADBEEFCAFEBABE, 0x3FD3333333333330]))


if __name__ == "__main__":
    unittest.main()
