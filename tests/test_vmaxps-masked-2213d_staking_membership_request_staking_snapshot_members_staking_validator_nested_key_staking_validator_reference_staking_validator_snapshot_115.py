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


# vmaxps xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x6C, 0x8A if z else 0x0A, 0x5F, 0xCB]


HIGH = [0x62, 0x51, 0x2C, 0x0F, 0x5F, 0xCB]  # xmm9{k7}, xmm10, xmm11
HIGH_Z = [0x62, 0x51, 0x2C, 0x8F, 0x5F, 0xCB]
MEM = [0x62, 0xF1, 0x6C, 0x0A, 0x5F, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF1, 0x6C, 0x8A, 0x5F, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0x6C, 0x0B, 0x5F, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF1, 0x6C, 0x0A, 0x5F, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF1, 0x6C, 0x8A, 0x5F, 0xD3]
ALIAS2 = [0x62, 0xF1, 0x6C, 0x0A, 0x5F, 0xDB]  # xmm3{k2}, xmm2, xmm3
ALIAS2_Z = [0x62, 0xF1, 0x6C, 0x8A, 0x5F, 0xDB]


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
                                 ("vmaxps", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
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
                # (vmaxpd/vmaxss/vmaxsd and the #UD mixes),
                # U=0, m-mmmm 00/0F38/0F3A, opcodes 5D/59/5E
                # (vminps/vmulps/vdivps), dest/src2
                # xmm17/19, reserved P0 bit, legacy prefix
                # or REX before EVEX
                for raw in ([0x62, 0xF1, 0x6C, 0x08, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x88, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x1A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x1A, 0x5F, 0x08],
                            [0x62, 0xF1, 0x6C, 0x2A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x4A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x6A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x02, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x68, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF0, 0x6C, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF3, 0x6C, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x5D, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x59, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0A, 0x5E, 0xCB],
                            [0x62, 0xE1, 0x6C, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xB1, 0x6C, 0x0A, 0x5F, 0xCB],
                            [0x62, 0xF5, 0x6C, 0x0A, 0x5F, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6C, 0x0A, 0x5F, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6C, 0x0A, 0x5F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1=[2.0,1.5,-3.0,+inf],
        # src2=[0.5,4.0,-1.0,10.0], maxima
        # [2.0,4.0,-1.0,+inf]; old dest distinct
        # dwords. Mask bit set takes the maximum,
        # clear keeps old dest merging or zero
        # zeroing.
        s1 = pack_bits([0x40000000, 0x3FC00000, 0xC0400000, 0x7F800000])
        s2 = pack_bits([0x3F000000, 0x40800000, 0xBF800000, 0x41200000])
        old = pack_bits([0x11111111, 0x22222222, 0x33333333, 0x44444444])
        prods = [0x40000000, 0x40800000, 0xBF800000, 0x7F800000]
        oldd = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 15, prods),
                        (base(z=1), 15, prods),
                        (base(), 0, oldd),
                        (base(z=1), 0, [0, 0, 0, 0]),
                        (base(), 1, [prods[0], oldd[1], oldd[2], oldd[3]]),
                        (base(z=1), 1, [prods[0], 0, 0, 0]),
                        (base(), 5, [prods[0], oldd[1], prods[2], oldd[3]]),
                        (base(z=1), 5, [prods[0], 0, prods[2], 0]),
                        (base(), 10, [oldd[0], prods[1], oldd[2], prods[3]]),
                        (base(z=1), 10, [0, prods[1], 0, prods[3]]),
                        # mask bits above lane 3 ignored
                        (base(), 16, oldd),
                        (base(z=1), 16, [0, 0, 0, 0]),
                        (base(), 17, [prods[0], oldd[1], oldd[2], oldd[3]]),
                        (base(), 0xFFFF, prods)):
                    m = run(mod, raw, {1: old, 2: s1, 3: s2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 10: s1, 11: s2}, k={7: 5})
                self.assertEqual(m.xmm[9], pack_bits(
                    [prods[0], oldd[1], prods[2], oldd[3]]))
                m = run(mod, HIGH_Z, {9: old, 10: s1, 11: s2}, k={7: 5})
                self.assertEqual(m.xmm[9], pack_bits([prods[0], 0, prods[2], 0]))
                # mem128 second source (native [rax]=src2)
                m = run(mod, MEM, {1: old, 2: s1}, regs={0: 0x1000},
                        mem={0x1000: s2}, k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [prods[0], oldd[1], prods[2], oldd[3]]))
                # alias dest = src1 / src2 (native)
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 5})
                self.assertEqual(m.xmm[2], pack_bits(
                    [prods[0], 0x3FC00000, prods[2], 0x7F800000]))
                m = run(mod, ALIAS1, {2: s1, 3: s2}, k={2: 0})
                self.assertEqual(m.xmm[2], s1)
                m = run(mod, ALIAS1_Z, {2: s1, 3: s2}, k={2: 5})
                self.assertEqual(m.xmm[2], pack_bits([prods[0], 0, prods[2], 0]))
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 10})
                self.assertEqual(m.xmm[3], pack_bits(
                    [0x3F000000, prods[1], 0xBF800000, prods[3]]))
                m = run(mod, ALIAS2, {2: s1, 3: s2}, k={2: 15})
                self.assertEqual(m.xmm[3], pack_bits(prods))
                m = run(mod, ALIAS2_Z, {2: s1, 3: s2}, k={2: 10})
                self.assertEqual(m.xmm[3], pack_bits([0, prods[1], 0, prods[3]]))

                # Intel MAXPS special cases (native):
                # equal +0/-0 in both orders and a NaN
                # in either source return the second
                # source bits; infinities compare
                # normally.
                s1b = pack_bits([0x00000000, 0x80000000,
                                 0x7FC00001, 0x3F800000])
                s2b = pack_bits([0x80000000, 0x00000000,
                                 0x40000000, 0xFFC00002])
                m = run(mod, base(), {1: old, 2: s1b, 3: s2b},
                        k={2: 15})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x80000000, 0x00000000, 0x40000000, 0xFFC00002]))
                m = run(mod, base(), {1: old, 2: s1b, 3: s2b},
                        k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x80000000, oldd[1], 0x40000000, oldd[3]]))
                s1c = pack_bits([0xFF800000, 0x7F800000,
                                 0xC0A00000, 0x40A00000])
                s2c = pack_bits([0x00000000, 0xFF800000,
                                 0x40A00000, 0xC0A00000])
                m = run(mod, base(), {1: old, 2: s1c, 3: s2c},
                        k={2: 15})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x00000000, 0x7F800000, 0x40A00000, 0x40A00000]))



if __name__ == "__main__":
    unittest.main()
