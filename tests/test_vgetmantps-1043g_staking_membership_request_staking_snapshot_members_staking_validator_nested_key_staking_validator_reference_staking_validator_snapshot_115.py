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



# vgetmantps xmm1, xmm3, imm8
def base(imm):
    return [0x62, 0xF3, 0x7D, 0x08, 0x26, 0xCB, imm]


HIGH = [0x62, 0x53, 0x7D, 0x08, 0x26, 0xCB, 9]  # xmm9, xmm11, 9
MEM = [0x62, 0xF3, 0x7D, 0x08, 0x26, 0x08, 1]  # xmm1, [rax], 1
MEM16 = [0x62, 0xF3, 0x7D, 0x08, 0x26, 0x48, 0x01, 2]  # [rax+16], 2
SIB = [0x62, 0xB3, 0x7D, 0x08, 0x26, 0x0C, 0x01, 4]  # [rcx+r8], 4
ALIAS = [0x62, 0xF3, 0x7D, 0x08, 0x26, 0xC9, 0]  # xmm1, xmm1, 0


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


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetmantps", ("x", 1), ("x", 3), 0, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 1))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 4))
                # writemask, z, EVEX.b, L'L != 00, V'=0,
                # vvvv != 1111, pp none/F3/F2, W=1
                # (vgetmantpd), m-mmmm 00/0F/0F38,
                # opcode 27 (vgetmantss), dest/src
                # xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF3, 0x7D, 0x09, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x88, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x18, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x28, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x48, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x68, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x00, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x75, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x05, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7C, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7E, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7F, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF0, 0x7D, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF1, 0x7D, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF2, 0x7D, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xE3, 0x7D, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xB3, 0x7D, 0x08, 0x26, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0x7D, 0x08, 0x26, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x7D, 0x08, 0x26, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, src [3, 5, -3, 6]
        src = pack([3.0, 5.0, -3.0, 6.0])
        cases = [(0, [1.5, 1.25, -1.5, 1.5]),
                 (1, [0.75, 1.25, -0.75, 1.5]),
                 (2, [0.75, 0.625, -0.75, 0.75]),
                 (3, [0.75, 1.25, -0.75, 0.75]),
                 (4, [1.5, 1.25, 1.5, 1.5]),
                 (7, [0.75, 1.25, 0.75, 0.75]),
                 (0x10, [1.5, 1.25, -1.5, 1.5]),
                 (0xD0, [1.5, 1.25, -1.5, 1.5])]
        # Interval boundaries: [1.25, 1.75, 2.5, -1.5], [.75, 1, 1.5, 2]
        src_b = pack([1.25, 1.75, 2.5, -1.5])
        cases_b = [(0, [1.25, 1.75, 1.25, -1.5]),
                   (1, [1.25, 1.75, 0.625, -1.5]),
                   (2, [0.625, 0.875, 0.625, -0.75]),
                   (3, [1.25, 0.875, 1.25, -0.75])]
        src_c = pack([0.75, 1.0, 1.5, 2.0])
        cases_c = [(0, [1.5, 1.0, 1.5, 1.0]),
                   (1, [0.75, 1.0, 1.5, 0.5]),
                   (2, [0.75, 0.5, 0.75, 0.5]),
                   (3, [0.75, 1.0, 0.75, 1.0])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases:
                    m = run(mod, base(imm), {3: src, 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                for imm, want in cases_b:
                    m = run(mod, base(imm), {3: src_b})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                for imm, want in cases_c:
                    m = run(mod, base(imm), {3: src_c})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                # imm8[3]: negative nonzero -> indefinite QNaN,
                # positive lanes unaffected; with imm8[2] too
                m = run(mod, base(8), {3: src})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3FC00000, 0x3FA00000, 0xFFC00000, 0x3FC00000]))
                m = run(mod, base(15), {3: src})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F400000, 0x3FA00000, 0xFFC00000, 0x3F400000]))
                # SNaN quieted, QNaN preserved, inf -> 1.0,
                # sign/QNaN controls exempt NaN, -inf QNaN at 8
                sp = pack_bits([0x7F800001, 0x7FC00001, 0x7F800000, 0xFF800000])
                m = run(mod, base(0), {3: sp})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0x7FC00001, 0x3F800000, 0xBF800000]))
                m = run(mod, base(4), {3: sp})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0x7FC00001, 0x3F800000, 0x3F800000]))
                m = run(mod, base(8), {3: sp})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0x7FC00001, 0x3F800000, 0xFFC00000]))
                neg = pack_bits([0xFF800001, 0xFFC00001, 0x00400000, 0x7F7FFFFF])
                m = run(mod, base(12), {3: neg})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFC00001, 0xFFC00001, 0x3F800000, 0x3FFFFFFF]))
                # Zero -> 1.0 signed (exempt from QNaN control),
                # denormals normalized per interval
                z = pack_bits([0x00000000, 0x80000000, 0x00000001, 0x007FFFFF])
                m = run(mod, base(0), {3: z})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F800000, 0xBF800000, 0x3F800000, 0x3FFFFFFE]))
                m = run(mod, base(1), {3: z})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F800000, 0xBF800000, 0x3F000000, 0x3F7FFFFE]))
                m = run(mod, base(3), {3: z})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F800000, 0xBF800000, 0x3F800000, 0x3F7FFFFE]))
                m = run(mod, base(12), {3: z})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F800000, 0x3F800000, 0x3F800000, 0x3FFFFFFE]))
                den = pack_bits([0x00000002, 0x00000003, 0x00600000, 0x80800000])
                m = run(mod, base(1), {3: den})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F800000, 0x3FC00000, 0x3F400000, 0xBF800000]))
                m = run(mod, base(3), {3: den})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F800000, 0x3F400000, 0x3F400000, 0xBF800000]))
                m = run(mod, HIGH, {11: src})
                self.assertEqual(m.xmm[9], pack_bits(
                    [0x3F400000, 0x3FA00000, 0xFFC00000, 0x3FC00000]))
                m = run(mod, MEM, {}, {0: 0x1000}, {0x1000: src})
                self.assertEqual(m.xmm[1], pack([0.75, 1.25, -0.75, 1.5]))
                m = run(mod, MEM16, {}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5, 9.5, 9.5]),
                         0x1010: src})
                self.assertEqual(m.xmm[1], pack([0.75, 0.625, -0.75, 0.75]))
                m = run(mod, ALIAS, {1: src})
                self.assertEqual(m.xmm[1], pack([1.5, 1.25, -1.5, 1.5]))


if __name__ == "__main__":
    unittest.main()
