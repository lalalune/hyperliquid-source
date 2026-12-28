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



# vcvtps2pd xmm1{k2}, xmm3
BASE = [0x62, 0xF1, 0x7C, 0x0A, 0x5A, 0xCB]
ZERO = [0x62, 0xF1, 0x7C, 0x8A, 0x5A, 0xCB]  # xmm1{k2}{z}, xmm3
HIGH = [0x62, 0x51, 0x7C, 0x0F, 0x5A, 0xCB]  # xmm9{k7}, xmm11
ALIAS = [0x62, 0xF1, 0x7C, 0x0A, 0x5A, 0xC9]  # xmm1{k2}, xmm1


def pack2(lo, hi):
    return lo | (hi << 64)


def pack_src(lo32, hi32):
    # upper 64 source bits are garbage: ignored
    return lo32 | (hi32 << 32) | (0x12345678DEADBEEF << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvtps2pd", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, ZERO)
                self.assertEqual(row.cc, 2 | (1 << 3))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7))
                # unmasked, z without mask, EVEX.b
                # (broadcast/SAE), L'L != 00, V'=0,
                # vvvv != 1111, W=1, pp 66/F3/F2,
                # m-mmmm 00/0F38/0F3A, opcode 5B,
                # dest/src xmm17, memory source
                # (m64), legacy prefix/REX
                for raw in ([0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x88, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x1A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x2A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x4A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x6A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x02, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x74, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF0, 0x7C, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF3, 0x7C, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xE1, 0x7C, 0x0A, 0x5A, 0xCB],
                            [0x62, 0xB1, 0x7C, 0x0A, 0x5A, 0xC9],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x5A, 0x08],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x5A, 0x48, 0x01],
                            [0x66, 0x62, 0xF1, 0x7C, 0x0A, 0x5A, 0xCB],
                            [0x48, 0x62, 0xF1, 0x7C, 0x0A, 0x5A, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Exact f32 -> f64 conversion of the two
        # singles in the source low 64 bits; all
        # values below are native results.
        cases = [
            (0x3FC00000, 0xC0100000,
             0x3FF8000000000000, 0xC002000000000000),
            (0x00000000, 0x80000000,
             0x0000000000000000, 0x8000000000000000),
            (0x7F800000, 0xFF800000,
             0x7FF0000000000000, 0xFFF0000000000000),
            # SNaN quieted, payload shifted; -QNaN
            (0x7F800001, 0xFFC12345,
             0x7FF8000020000000, 0xFFF82468A0000000),
            # smallest f32 denormal, largest
            # negative denormal -> normal f64
            (0x00000001, 0x807FFFFF,
             0x36A0000000000000, 0xB80FFFFFC0000000),
            (0x7F7FFFFF, 0x3F800000,
             0x47EFFFFFE0000000, 0x3FF0000000000000),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for lo, hi, want_lo, want_hi in cases:
                    m = run(mod, BASE, {3: pack_src(lo, hi),
                                        1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack2(want_lo, want_hi))
                lo, hi, want_lo, want_hi = cases[0]
                m = run(mod, HIGH, {11: pack_src(lo, hi)})
                self.assertEqual(m.xmm[9], pack2(want_lo, want_hi))
                # Per-element writemask, native
                # vectors: src singles [1.5, -2.25],
                # old dest kept merging / zeroed
                # zeroing in inactive lanes; mask
                # bits above lane 1 ignored
                msrc = pack_src(lo, hi)
                old = pack2(0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF)
                red = [want_lo, want_hi]
                for kval, want in [(0, [0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF]),
                                   (1, [red[0], 0x0123456789ABCDEF]),
                                   (2, [0xDEADBEEFCAFEBABE, red[1]]),
                                   (3, red), (0xFF, red),
                                   (0xFC, [0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF]),
                                   (0xFE, [0xDEADBEEFCAFEBABE, red[1]])]:
                    m = run(mod, BASE, {3: msrc, 1: old}, k={2: kval})
                    self.assertEqual(m.xmm[1], pack2(*want), kval)
                for kval, want in [(0, [0, 0]), (1, [red[0], 0]),
                                   (2, [0, red[1]]), (3, red),
                                   (0xFE, [0, red[1]])]:
                    m = run(mod, ZERO, {3: msrc, 1: old}, k={2: kval})
                    self.assertEqual(m.xmm[1], pack2(*want), kval)
                # SNaN lane inactive: not quieted,
                # old element kept merging
                sp = pack_src(0x7F800001, 0xFFC12345)
                m = run(mod, BASE, {3: sp, 1: old}, k={2: 1})
                self.assertEqual(m.xmm[1], pack2(
                    0x7FF8000020000000, 0x0123456789ABCDEF))
                m = run(mod, BASE, {3: sp, 1: old}, k={2: 2})
                self.assertEqual(m.xmm[1], pack2(
                    0xDEADBEEFCAFEBABE, 0xFFF82468A0000000))
                m = run(mod, ZERO, {3: sp, 1: old}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                # Alias dest=src merging: inactive
                # lane keeps the old 64-bit element
                # (the packed singles pair there)
                alias_src = pack2(0xC01000003FC00000, 0x12345678DEADBEEF)
                m = run(mod, ALIAS, {1: alias_src}, k={2: 1})
                self.assertEqual(m.xmm[1], pack2(
                    red[0], 0x12345678DEADBEEF))
                m = run(mod, ALIAS, {1: alias_src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack2(
                    0xC01000003FC00000, red[1]))


if __name__ == "__main__":
    unittest.main()
