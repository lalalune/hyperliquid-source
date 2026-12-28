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


# vdivps xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x6C, 0x8A if z else 0x0A, 0x5E, 0xCB]


HIGH = [0x62, 0x51, 0x2C, 0x0F, 0x5E, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0x2C, 0x8F, 0x5E, 0xCB]
MEM = [0x62, 0xF1, 0x6C, 0x0A, 0x5E, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0x6C, 0x8A, 0x5E, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0x6C, 0x0B, 0x5E, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0x6C, 0x0A, 0x5E, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF1, 0x6C, 0x8A, 0x5E, 0xD3]
ALIAS2 = [0x62, 0xF1, 0x6C, 0x0A, 0x5E, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF1, 0x6C, 0x8A, 0x5E, 0xDB]


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vdivps", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # unmasked, z without mask, EVEX.b (register
                # and broadcast mem), L'L, V'=0, pp/W combos
                # (vdivpd/vdivss/vdivsd and the #UD mixes),
                # U=0, m-mmmm 00/0F38/0F3A, opcodes 58/5C/5E
                # (vaddps/vsubps/vmulps), dest/src2
                # xmm17/19, reserved P0 bit, legacy prefix
                # or REX before EVEX
                for raw in ([0x62, 0xF1, 0x6C, 0x08, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x88, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x1A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x1A, 0x59, 0x08],
                            [0x62, 0xF1, 0x6C, 0x2A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x4A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x6A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x02, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0x68, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF0, 0x6C, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x58, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x5C, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x59, 0xCB],
                            [0x62, 0xE1, 0x6C, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xB1, 0x6C, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xF5, 0x6C, 0x0A, 0x5E, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6C, 0x0A, 0x5E, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6C, 0x0A, 0x5E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1=[2.0,-0.0,1.5,-3.0],
        # src2=[0.5,8.0,4.0,0.25], quotients
        # [4.0,-0.0,0.375,-12.0]; old dest distinct
        # dwords. Mask bit set takes the quotient,
        # clear keeps old dest merging or zero
        # zeroing.
        s1 = pack_bits([0x40000000, 0x80000000, 0x3FC00000, 0xC0400000])
        s2 = pack_bits([0x3F000000, 0x41000000, 0x40800000, 0x3E800000])
        old = pack_bits([0x11111111, 0x22222222, 0x33333333, 0x44444444])
        quots = [0x40800000, 0x80000000, 0x3EC00000, 0xC1400000]
        oldd = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 15, quots),
                        (base(z=1), 15, quots),
                        (base(), 0, oldd),
                        (base(z=1), 0, [0, 0, 0, 0]),
                        (base(), 1, [quots[0], oldd[1], oldd[2], oldd[3]]),
                        (base(z=1), 1, [quots[0], 0, 0, 0]),
                        (base(), 5, [quots[0], oldd[1], quots[2], oldd[3]]),
                        (base(z=1), 5, [quots[0], 0, quots[2], 0]),
                        (base(), 10, [oldd[0], quots[1], oldd[2], quots[3]]),
                        (base(z=1), 10, [0, quots[1], 0, quots[3]]),
                        # mask bits above lane 3 ignored
                        (base(), 16, oldd),
                        (base(z=1), 16, [0, 0, 0, 0]),
                        (base(), 17, [quots[0], oldd[1], oldd[2], oldd[3]]),
                        (base(), 0xFFFF, quots)):
                    m = run(mod, raw, {1: old, 2: s1, 3: s2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 10: s1, 11: s2}, k={7: 5})
                self.assertEqual(m.xmm[9], pack_bits(
                    [quots[0], oldd[1], quots[2], oldd[3]]))
                m = run(mod, HIGH_Z, {9: old, 10: s1, 11: s2}, k={7: 5})
                self.assertEqual(m.xmm[9], pack_bits([quots[0], 0, quots[2], 0]))
                # mem128 second source (native [rax]=src2)
                m = run(mod, MEM, {1: old, 2: s1}, regs={0: 0x1000},
                        mem={0x1000: s2}, k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [quots[0], oldd[1], quots[2], oldd[3]]))
                # alias dest = src1 / src2 (native)
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 5})
                self.assertEqual(m.xmm[2], pack_bits(
                    [quots[0], 0x80000000, quots[2], 0xC0400000]))
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 0})
                self.assertEqual(m.xmm[2], s1)
                m = run(mod, ALIAS1_Z, {2: s1, 3: s2}, k={2: 5})
                self.assertEqual(m.xmm[2], pack_bits([quots[0], 0, quots[2], 0]))
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 10})
                self.assertEqual(m.xmm[3], pack_bits(
                    [0x3F000000, quots[1], 0x40800000, quots[3]]))
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 15})
                self.assertEqual(m.xmm[3], pack_bits(quots))
                m = run(mod, ALIAS2_Z, {2: s1, 3: s2}, k={2: 10})
                self.assertEqual(m.xmm[3], pack_bits([0, quots[1], 0, quots[3]]))
                # div-by-zero, 0/0, inf/inf (native)
                m = run(mod, base(), {1: old,
                        2: pack_bits([0x3F800000, 0xBF800000, 0, 0x7F800000]),
                        3: pack_bits([0, 0, 0, 0x7F800000])}, k={2: 15})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7F800000, 0xFF800000, 0xFFC00000, 0xFFC00000]))
                # float32 rounding, signed zero, overflow
                m = run(mod, base(), {1: old,
                        2: pack_bits([0x3F800000, 0x40000000, 0x80000000, 0x7F7FFFFF]),
                        3: pack_bits([0x40400000, 0x40400000, 0x40A00000, 0x3F000000])},
                        k={2: 15})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3EAAAAAB, 0x3F2AAAAB, 0x80000000, 0x7F800000]))
                # NaN propagation quieted, first source first
                m = run(mod, base(), {1: old,
                        2: pack_bits([0x7FC00001, 0x7F800001, 0x3F800000, 0x3F800000]),
                        3: pack_bits([0x3F800000, 0x3F800000, 0x7FC12345, 0xFFA00001])},
                        k={2: 15})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0x7FC00001, 0x7FC12345, 0xFFE00001]))
                # subnormal result, underflow tie, finite/inf
                m = run(mod, base(), {1: old,
                        2: pack_bits([0x00800000, 0x00000001, 0x3F800000, 0xBF800000]),
                        3: pack_bits([0x40000000, 0x40000000, 0x7F800000, 0x7F800000])},
                        k={2: 15})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x00400000, 0, 0, 0x80000000]))



if __name__ == "__main__":
    unittest.main()
