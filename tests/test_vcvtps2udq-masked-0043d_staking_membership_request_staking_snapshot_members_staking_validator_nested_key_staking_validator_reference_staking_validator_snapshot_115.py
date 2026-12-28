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


# vcvtps2udq xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x7C, 0x8A if z else 0x0A, 0x79, 0xCA]


HIGH = [0x62, 0x51, 0x7C, 0x0F, 0x79, 0xCB]  # xmm9{k7}, xmm11
HIGH_Z = [0x62, 0x51, 0x7C, 0x8F, 0x79, 0xCB]
MEM = [0x62, 0xF1, 0x7C, 0x0A, 0x79, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF1, 0x7C, 0x8A, 0x79, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0x7C, 0x0B, 0x79, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0x7C, 0x0A, 0x79, 0xC9]  # xmm1{k2}, xmm1
ALIAS_Z = [0x62, 0xF1, 0x7C, 0x8A, 0x79, 0xC9]

# float32 lanes 1.9, -1.9, 2147483648.0, -0.5 and
# their native rounding (nearest even) conversions
SRC_D = [0x3FF33333, 0xBFF33333, 0x4F000000, 0xBF000000]
CVT_D = [0x00000002, 0xFFFFFFFF, 0x80000000, 0x00000000]
OLD_D = [0xA0A0A0A0, 0xB1B1B1B1, 0xC2C2C2C2, 0xD3D3D3D3]


def pack_dwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


def expected(mask, z, cvt=CVT_D, old=OLD_D):
    return pack_dwords([
        cvt[lane] if (mask >> lane) & 1 else (0 if z else old[lane])
        for lane in range(4)])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvtps2udq", ("x", 1), ("x", 2), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, EVEX.b (register
                # SAE and memory broadcast), L'L, V'=0,
                # EVEX.vvvv other than 1111, vcvtpd2udq
                # (W=1), vcvtps2uqq (pp=66), pp=F3/F2,
                # U=0, m-mmmm 00/0F38/0F3A, vcvttps2udq
                # (opcode 78), opcode 7A, dest/src
                # xmm17/19, reserved P0 bit, legacy
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x7C, 0x08, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x88, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x1A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x1A, 0x79, 0x08],
                            [0x62, 0xF1, 0x7C, 0x2A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x4A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x6A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x02, 0x79, 0xCA],
                            [0x62, 0xF1, 0x74, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x04, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x79, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF0, 0x7C, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF3, 0x7C, 0x0A, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x7A, 0xCA],
                            [0x62, 0xE1, 0x7C, 0x0A, 0x79, 0xCA],
                            [0x62, 0xB1, 0x7C, 0x0A, 0x79, 0xCB],
                            [0x62, 0xF5, 0x7C, 0x0A, 0x79, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7C, 0x0A, 0x79, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7C, 0x0A, 0x79, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src float32 lanes 1.9, -1.9,
        # 2147483648.0, -0.5 convert to CVT_D, old dest
        # dwords OLD_D.
        src = pack_dwords(SRC_D)
        old = pack_dwords(OLD_D)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask in range(16):
                    for z in (0, 1):
                        m = run(mod, base(z=z), {1: old, 2: src},
                                k={2: mask})
                        self.assertEqual(m.xmm[1], expected(mask, z),
                                         (mask, z))
                # explicit native spot checks
                m = run(mod, base(), {1: old, 2: src}, k={2: 0xF})
                self.assertEqual(m.xmm[1], 0x0000000080000000
                                 << 64 | 0xFFFFFFFF00000002)
                m = run(mod, base(z=1), {1: old, 2: src}, k={2: 0x5})
                self.assertEqual(m.xmm[1], 0x0000000080000000
                                 << 64 | 0x0000000000000002)
                # 0.0, NaN, +inf, 4294967296.0 natively
                edge = pack_dwords([0x00000000, 0x7FC00000,
                                    0x7F800000, 0x4F800000])
                m = run(mod, base(), {1: old, 2: edge}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]))
                # 3.5, 123456.75, -inf, 4294967040.0
                edge = pack_dwords([0x40600000, 0x47F12060,
                                    0xFF800000, 0x4F7FFFFF])
                m = run(mod, base(), {1: old, 2: edge}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [4, 0x0001E241, 0xFFFFFFFF, 0xFFFFFF00]))
                # ties to even: 0.5, 1.5, 2.5, 3.5 natively
                edge = pack_dwords([0x3F000000, 0x3FC00000,
                                    0x40200000, 0x40600000])
                m = run(mod, base(), {1: old, 2: edge}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [0, 2, 2, 4]))
                # -0.5, -0.6, -1.5, 4.5 natively
                edge = pack_dwords([0xBF000000, 0xBF19999A,
                                    0xBFC00000, 0x40900000])
                m = run(mod, base(), {1: old, 2: edge}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [0, 0xFFFFFFFF, 0xFFFFFFFF, 4]))
                m = run(mod, HIGH, {9: old, 11: src}, k={7: 0xA})
                self.assertEqual(m.xmm[9], expected(0xA, 0))
                m = run(mod, HIGH_Z, {9: old, 11: src}, k={7: 0xA})
                self.assertEqual(m.xmm[9], expected(0xA, 1))
                # mem128 source (native [rax]=src, mask 0101)
                m = run(mod, MEM, {1: old}, regs={0: 0x1000},
                        mem={0x1000: src}, k={2: 0x5})
                self.assertEqual(m.xmm[1], expected(0x5, 0))
                # alias dest = source (native): float32
                # lanes 2.9, 5.1, 7.9, 9.2 under mask 0101
                # keep the old float bits on clear lanes
                alias = pack_dwords([0x4039999A, 0x40A33333,
                                     0x40FCCCCD, 0x41133333])
                m = run(mod, ALIAS, {1: alias}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [3, 0x40A33333, 8, 0x41133333]))
                m = run(mod, ALIAS_Z, {1: alias}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_dwords(
                    [0, 5, 0, 9]))
                m = run(mod, ALIAS, {1: alias}, k={2: 0})
                self.assertEqual(m.xmm[1], alias)
                m = run(mod, ALIAS_Z, {1: alias}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
