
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



# vrangess xmm1{k2}, xmm2, xmm3, imm8 (merging);
# z=1 gives the {z} zeroing form
def base(imm, z=0):
    return [0x62, 0xF3, 0x6D, 0x0A | (z << 7), 0x51, 0xCB, imm]


HIGH = [0x62, 0x53, 0x2D, 0x0F, 0x51, 0xCB, 9]   # xmm9{k7}, xmm10, xmm11, 9
HIGHZ = [0x62, 0x53, 0x2D, 0x8F, 0x51, 0xCB, 9]  # xmm9{k7}{z}, xmm10, xmm11, 9
ALIAS1 = [0x62, 0xF3, 0x75, 0x0A, 0x51, 0xCB, 4]  # xmm1{k2}, xmm1, xmm3, 4
ALIAS1Z = [0x62, 0xF3, 0x75, 0x8A, 0x51, 0xCB, 4]
ALIAS2 = [0x62, 0xF3, 0x6D, 0x0A, 0x51, 0xC9, 4]  # xmm1{k2}, xmm2, xmm1, 4
UPPER = [0x40E00000, 0xC1000000, 0x41100000]  # src1 lanes 7.0, -8.0, 9.0
OLD = [0xAAAAAAAA, 0x11111111, 0x22222222, 0x33333333]


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


def src1_of(low):
    return pack_bits([low] + UPPER)


def want(low):
    return pack_bits([low] + UPPER)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrangess", ("x", 1), ("x", 3),
                                  0 | (2 << 8) | (2 << 12), 7, 16))
                row = dec(mod, base(4, z=1))
                self.assertEqual(row.cc, 4 | (2 << 8) | (2 << 12) | (1 << 15))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9 | (10 << 8) | (7 << 12)))
                row = dec(mod, HIGHZ)
                self.assertEqual(row.cc, 9 | (10 << 8) | (7 << 12) | (1 << 15))
                # L'L=01/10 accepted as LIG, merging and zeroing
                for p2 in (0x2A, 0x4A, 0xAA, 0xCA):
                    row = dec(mod, [0x62, 0xF3, 0x6D, p2, 0x51, 0xCB, 5])
                    self.assertEqual((row.op, row.cc),
                                     ("vrangess", 5 | (2 << 8) | (2 << 12) |
                                      ((p2 >> 7) << 15)))
                # unmasked aaa=0, z without mask, EVEX.b
                # register (SAE) and memory, L'L=11 merging
                # and zeroing, V'=0 (src1 xmm17), pp
                # none/F3/F2, W=1 (vrangesd), m-mmmm
                # 00/0F/0F38, opcode 50 (vrangeps), memory
                # src2, dest/src2 xmm17, EVEX.U=0,
                # legacy prefix/REX
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x88, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x1A, 0x51, 0x08, 0],
                            [0x62, 0xF3, 0x6D, 0x6A, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0xEA, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x75, 0x02, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x0A, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6F, 0x0A, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x0A, 0x51, 0xCB, 0],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x51, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x51, 0xCB, 0],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x51, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x51, 0x08, 0],
                            [0x62, 0xF3, 0x6D, 0x8A, 0x51, 0x48, 0x04, 0],
                            [0x62, 0xE3, 0x6D, 0x0A, 0x51, 0xCB, 0],
                            [0x62, 0xB3, 0x6D, 0x0A, 0x51, 0xC9, 0],
                            [0x62, 0xF3, 0x69, 0x0A, 0x51, 0xCB, 0],
                            [0x66, 0x62, 0xF3, 0x6D, 0x0A, 0x51, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x6D, 0x0A, 0x51, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Masked-on native vectors (writemask k2 bit 0
        # set; src1 upper lanes 7.0/-8.0/9.0 copied)
        cases = [
            (0x3F800000, 0x40000000, 0, 0x3F800000),
            (0x3F800000, 0x40000000, 1, 0x40000000),
            (0x3F800000, 0x40000000, 2, 0x3F800000),
            (0x3F800000, 0x40000000, 3, 0x40000000),
            (0x3F800000, 0x40000000, 12, 0xBF800000),
            (0xC0400000, 0xC0800000, 0, 0xC0800000),
            (0xC0400000, 0xC0800000, 1, 0xC0400000),
            (0xC0400000, 0xC0800000, 2, 0xC0400000),
            (0xC0400000, 0xC0800000, 3, 0xC0800000),
            (0xC0400000, 0xC0800000, 4, 0xC0800000),
            (0xC0400000, 0xC0800000, 8, 0x40800000),
            (0xC0400000, 0xC0800000, 9, 0x40400000),
            (0xBF800000, 0x40000000, 0, 0xBF800000),
            (0xBF800000, 0x40000000, 1, 0xC0000000),
            (0xBF800000, 0x40000000, 4, 0xBF800000),
            (0xBF800000, 0x40000000, 5, 0x40000000),
            (0x40400000, 0xC0400000, 0, 0x40400000),
            (0x40400000, 0xC0400000, 4, 0xC0400000),
            (0x40400000, 0xC0400000, 5, 0x40400000),
            (0x00000000, 0x80000000, 4, 0x80000000),
            (0x00000000, 0x80000000, 5, 0x00000000),
            (0x7F800001, 0x40000000, 12, 0x7FC00001),
            (0x40000000, 0xFF800001, 8, 0xFFC00001),
            (0x7FC00000, 0x40000000, 12, 0xC0000000),
            (0xFFC00001, 0x7FC00002, 8, 0x7FC00001),
            (0x7F800000, 0xFF800000, 4, 0xFF800000),
            (0xC0400000, 0xC0800000, 0xF0, 0xC0800000),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for a, b, imm, low in cases:
                    for z in (0, 1):
                        m = run(mod, base(imm, z),
                                {2: src1_of(a),
                                 3: pack_bits([b, 0xDEADBEEF, 0, 0]),
                                 1: pack_bits(OLD)}, k={2: 1})
                        self.assertEqual(m.xmm[1], want(low), (a, b, imm, z))
                # Only writemask bit 0 matters; masked off
                # merging keeps old low lane, zeroing
                # clears it, upper lanes from src1 either
                # way (native, old dest 0xAAAAAAAA...)
                for wm in (0, 2, 0xFE):
                    m = run(mod, base(0), {2: src1_of(0x3F800000),
                                           3: pack_bits([0x40000000, 0, 0, 0]),
                                           1: pack_bits(OLD)}, k={2: wm})
                    self.assertEqual(m.xmm[1], want(0xAAAAAAAA), wm)
                    m = run(mod, base(0, z=1), {2: src1_of(0x3F800000),
                                                3: pack_bits([0x40000000, 0, 0, 0]),
                                                1: pack_bits(OLD)}, k={2: wm})
                    self.assertEqual(m.xmm[1], want(0), wm)
                for wm in (1, 3, 0xFF):
                    m = run(mod, base(0, z=1), {2: src1_of(0x3F800000),
                                                3: pack_bits([0x40000000, 0, 0, 0]),
                                                1: pack_bits(OLD)}, k={2: wm})
                    self.assertEqual(m.xmm[1], want(0x3F800000), wm)
                # SNaN masked off is not quieted
                for wm, z, low in ((0, 0, 0xAAAAAAAA), (0, 1, 0),
                                   (2, 0, 0xAAAAAAAA)):
                    m = run(mod, base(12, z), {2: src1_of(0x7F800001),
                                               3: pack_bits([0x40000000, 0, 0, 0]),
                                               1: pack_bits(OLD)}, k={2: wm})
                    self.assertEqual(m.xmm[1], want(low), (wm, z))
                # High registers, merging and zeroing
                m = run(mod, HIGH, {10: src1_of(0x3F800000),
                                    11: pack_bits([0x40000000, 0, 0, 0]),
                                    9: pack_bits(OLD)}, k={7: 3})
                self.assertEqual(m.xmm[9], want(0x40000000))
                m = run(mod, HIGHZ, {10: src1_of(0x3F800000),
                                     11: pack_bits([0x40000000, 0, 0, 0]),
                                     9: pack_bits(OLD)}, k={7: 2})
                self.assertEqual(m.xmm[9], want(0))
                # Dest aliasing src1 / src2, on and off
                old1 = pack_bits([0xC0400000, 0x11111111, 0x22222222, 0x33333333])
                m = run(mod, ALIAS1, {1: old1,
                                      3: pack_bits([0xC0800000, 0, 0, 0])},
                        k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xC0800000, 0x11111111, 0x22222222, 0x33333333]))
                m = run(mod, ALIAS1, {1: old1,
                                      3: pack_bits([0xC0800000, 0, 0, 0])},
                        k={2: 0})
                self.assertEqual(m.xmm[1], old1)
                m = run(mod, ALIAS1Z, {1: old1,
                                       3: pack_bits([0xC0800000, 0, 0, 0])},
                        k={2: 0})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0x11111111, 0x22222222, 0x33333333]))
                m = run(mod, ALIAS2, {2: src1_of(0xC0400000),
                                      1: pack_bits([0xC0800000, 0, 0, 0])},
                        k={2: 1})
                self.assertEqual(m.xmm[1], want(0xC0800000))
                m = run(mod, ALIAS2, {2: src1_of(0xC0400000),
                                      1: pack_bits([0xC0800000, 0, 0, 0])},
                        k={2: 0})
                self.assertEqual(m.xmm[1], want(0xC0800000))


if __name__ == "__main__":
    unittest.main()
