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



# masked vrcp14ps xmm1{k2}, xmm3
BASE = [0x62, 0xF2, 0x7D, 0x0A, 0x4C, 0xCB]
BASEZ = [0x62, 0xF2, 0x7D, 0x8A, 0x4C, 0xCB]  # {z}
HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x4C, 0xDC]  # xmm11{k7}, xmm12
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x4C, 0xC9]  # xmm1{k2}, xmm1
ALIASZ = [0x62, 0xF2, 0x7D, 0x8A, 0x4C, 0xC9]  # {z}


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


OLD = pack_bits([0x11111111, 0x22222222, 0x33333333, 0x44444444])


def f32(bits):
    return struct.unpack("<f", struct.pack("<I", bits))[0]


# Exact results (native): powers of two, zero/inf,
# NaN quieting, denormal overflow, max float.
EXACT = [
    ([0x3F800000, 0x40000000, 0x40400000, 0xC0800000],
     None),  # finite, checked by bound below
    ([0x3E800000, 0x41000000, 0x44800000, 0xBE000000],
     [0x40800000, 0x3E000000, 0x3A800000, 0xC1000000]),
    ([0x00000000, 0x80000000, 0x7F800000, 0xFF800000],
     [0x7F800000, 0xFF800000, 0x00000000, 0x80000000]),
    ([0x7F800001, 0xFFC00001, 0x7FC00003, 0xFF800001],
     [0x7FC00001, 0xFFC00001, 0x7FC00003, 0xFFC00001]),
    ([0x00000001, 0x007FFFFF, 0x80000001, 0x00400000],
     [0x7F800000, None, 0xFF800000, None]),
    ([0x7F7FFFFF, 0xFF7FFFFF, 0x3F000000, 0xBE800000],
     [0x00200000, 0x80200000, 0x40000000, 0xC0800000]),
]

# (src bits, native hardware dst bits) finite lanes:
# model must be within 2^-14 relative of both the
# exact reciprocal and the native approximation.
FINITE = [
    (0x40400000, 0x3EAAAA80), (0x3FC00000, 0x3F2AAA80),
    (0x41200000, 0x3DCCCB80), (0x3DCCCCCD, 0x41200080),
    (0x42C80000, 0x3C23D680), (0xC0400000, 0xBEAAAA80),
    (0x40E00000, 0x3E124880), (0x007FFFFF, 0x7E800000),
    (0x00400000, 0x7F000000), (0x00800000, 0x7E800000),
    (0x0DA24260, 0x7149F280), (0x3F800001, 0x3F7FFE00),
    (0x3F7FFFFF, 0x3F800000), (0x7149F2CA, 0x0DA24200),
    (0x47F12000, 0x3707E580), (0x3A83126F, 0x447A0280),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc,
                     row.size, row.width),
                    ("vrcp14ps", ("x", 1), ("x", 3), 2 << 8, 6, 16))
                row = dec(mod, BASEZ)
                self.assertEqual(row.cc, (2 << 8) | (1 << 11))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x09, 0x4C, 0xCB])
                self.assertEqual(row.cc, 1 << 8)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 12), 7 << 8))
                # unmasked, z without mask, EVEX.b,
                # L'L != 00, V'=0, vvvv != 1111,
                # pp none/F3/F2, W=1 (vrcp14pd),
                # m-mmmm 00/0F/0F3A, opcode 4D/4E,
                # dest/src above xmm15,
                # memory/broadcast source, legacy/REX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x88, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x02, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x05, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x4C, 0x08],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x4C, 0x48, 0x01],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x4C, 0x08],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x4C, 0xCB],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x4C, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src, want in EXACT:
                    m = run(mod, BASE,
                            {3: pack_bits(src),
                             1: (1 << 128) - 1})
                    if want is not None:
                        for lane in range(4):
                            if want[lane] is not None:
                                self.assertEqual(
                                    (m.xmm[1] >> (32 * lane))
                                    & 0xFFFFFFFF, want[lane])
                for src_bits, native_bits in FINITE:
                    m = run(mod, BASE,
                            {3: pack_bits([src_bits] * 4)})
                    got = f32(m.xmm[1] & 0xFFFFFFFF)
                    exact = 1.0 / f32(src_bits)
                    self.assertLess(
                        abs(got - exact) / abs(exact), 2 ** -14)
                    native = f32(native_bits)
                    self.assertLess(
                        abs(got - native) / abs(native),
                        2 ** -13)
                src, want = EXACT[2]
                m = run(mod, HIGH, {12: pack_bits(src)})
                self.assertEqual(m.xmm[11], pack_bits(want))
                # dest aliasing source
                m = run(mod, ALIAS, {1: pack_bits(src)})
                self.assertEqual(m.xmm[1], pack_bits(want))
                # Per-element writemask, exact lanes:
                # inactive SNaN/zero lanes untouched
                sp2 = pack_bits([0x40000000, 0x7F800001,
                                 0x00000000, 0xC0800000])
                for raw, kval, want2 in (
                        (BASE, 0x05, [0x3F000000, 0x22222222, 0x7F800000, 0x44444444]),
                        (BASEZ, 0x05, [0x3F000000, 0, 0x7F800000, 0]),
                        (BASE, 0x0A, [0x11111111, 0x7FC00001, 0x33333333, 0xBE800000]),
                        (BASEZ, 0x0A, [0, 0x7FC00001, 0, 0xBE800000]),
                        (BASE, 0, [0x11111111, 0x22222222, 0x33333333, 0x44444444]),
                        (BASEZ, 0, [0, 0, 0, 0]),
                        (BASE, 0xF0, [0x11111111, 0x22222222, 0x33333333, 0x44444444]),
                        (BASE, 0xFFFF, [0x3F000000, 0x7FC00001, 0x7F800000, 0xBE800000])):
                    m = run(mod, raw, {3: sp2, 1: OLD}, k={2: kval})
                    self.assertEqual(m.xmm[1], pack_bits(want2), (raw, kval))
                # Approximate lane under partial mask:
                # lanes 0,2 within 2^-14 of 1/3 and of
                # the native 0x3EAAAA80, lanes 1,3 old
                m = run(mod, BASE, {3: pack_bits([0x40400000] * 4),
                                    1: OLD}, k={2: 0x05})
                for lane in (0, 2):
                    got = f32((m.xmm[1] >> (32 * lane)) & 0xFFFFFFFF)
                    self.assertLess(abs(got - 1.0 / 3.0) / (1.0 / 3.0),
                                    2 ** -14)
                    native = f32(0x3EAAAA80)
                    self.assertLess(abs(got - native) / native, 2 ** -13)
                self.assertEqual((m.xmm[1] >> 32) & 0xFFFFFFFF, 0x22222222)
                self.assertEqual((m.xmm[1] >> 96) & 0xFFFFFFFF, 0x44444444)
                m = run(mod, ALIAS, {1: sp2}, k={2: 0x05})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F000000, 0x7F800001, 0x7F800000, 0xC0800000]))
                m = run(mod, ALIASZ, {1: sp2}, k={2: 0x05})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F000000, 0, 0x7F800000, 0]))
                m = run(mod, HIGH, {12: sp2, 11: OLD}, k={7: 0x0A})
                self.assertEqual(m.xmm[11], pack_bits(
                    [0x11111111, 0x7FC00001, 0x33333333, 0xBE800000]))


if __name__ == "__main__":
    unittest.main()
