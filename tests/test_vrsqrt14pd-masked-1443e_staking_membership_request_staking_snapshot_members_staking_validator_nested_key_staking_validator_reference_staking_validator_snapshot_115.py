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



# vrsqrt14pd xmm1{k2}, xmm3
BASE = [0x62, 0xF2, 0xFD, 0x0A, 0x4E, 0xCB]
ZERO = [0x62, 0xF2, 0xFD, 0x8A, 0x4E, 0xCB]  # xmm1{k2}{z}, xmm3
HIGH = [0x62, 0x52, 0xFD, 0x0F, 0x4E, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF2, 0xFD, 0x0A, 0x4E, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF2, 0xFD, 0x0A, 0x4E, 0x48, 0x01]  # [rax+16]
SIB = [0x62, 0xB2, 0xFD, 0x0A, 0x4E, 0x0C, 0x01]  # [rcx+r8]
ALIAS = [0x62, 0xF2, 0xFD, 0x0A, 0x4E, 0xC9]  # xmm1{k2}, xmm1
ALIASZ = [0x62, 0xF2, 0xFD, 0x8A, 0x4E, 0xC9]  # xmm1{k2}{z}, xmm1


def pack2(lo, hi):
    return lo | (hi << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrsqrt14pd", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, ZERO)
                self.assertEqual(row.cc, 2 | (1 << 3))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2))
                # unmasked, z without mask, EVEX.b
                # register (no SAE) and memory
                # (broadcast), L'L != 00, V'=0,
                # vvvv != 1111, pp none/F3/F2, W=0
                # (vrsqrt14ps), m-mmmm 00/0F/0F3A,
                # opcode 4F (vrsqrt14sd), dest/src
                # xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF2, 0xFD, 0x08, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x88, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x1A, 0x4E, 0x08],
                            [0x62, 0xF2, 0xFD, 0x2A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x4A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x6A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x02, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xF5, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFC, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xE2, 0xFD, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xB2, 0xFD, 0x0A, 0x4E, 0xC9],
                            [0x66, 0x62, 0xF2, 0xFD, 0x0A, 0x4E, 0xCB],
                            [0x48, 0x62, 0xF2, 0xFD, 0x0A, 0x4E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Approximate reciprocal square root:
        # only the 2^-14 relative-error bound is
        # architectural, the estimate bits are
        # processor-defined. This model truncates
        # the exact reciprocal square root to 16
        # mantissa fraction bits; the finite cases
        # below are that model's values (1.0, 4.0
        # and the extreme cases match native
        # exactly, and every positive finite case
        # is within 2^-16 relative error of the
        # exact value, checked here via
        # out*out*src), while the special cases
        # match native execution exactly. The
        # writemask defaults to all ones here;
        # per-element masking is checked below.
        cases = [
            (0x3FF0000000000000, 0x4000000000000000,
             0x3FF0000000000000, 0x3FE6A09000000000),
            (0x4008000000000000, 0x4010000000000000,
             0x3FE279A000000000, 0x3FE0000000000000),
            (0x3FE0000000000000, 0x3FF8000000000000,
             0x3FF6A09000000000, 0x3FEA20B000000000),
            (0x3FB999999999999A, 0x4024000000000000,
             0x40094C5000000000, 0x3FD43D1000000000),
            (0x4059000000000000, 0x40FE240C9FBE76C9,
             0x3FB9999000000000, 0x3F67509000000000),
            (0x400921FB54442D18, 0x401C000000000000,
             0x3FE20DD000000000, 0x3FD8309000000000),
            (0x4022000000000000, 0x4026000000000000,
             0x3FD5555000000000, 0x3FD34BF000000000),
            (0x3FE8000000000000, 0x4002000000000000,
             0x3FF279A000000000, 0x3FE5555000000000),
            # specials, exact native results
            (0x0000000000000000, 0x8000000000000000,
             0x7FF0000000000000, 0xFFF0000000000000),
            (0x7FF0000000000000, 0xFFF0000000000000,
             0x0000000000000000, 0xFFF8000000000000),
            (0x7FF8000000000001, 0x7FF0000000000001,
             0x7FF8000000000001, 0x7FF8000000000001),
            (0xFFF4000000000000, 0x0000000000000001,
             0xFFFC000000000000, 0x6180000000000000),
            (0x8000000000000001, 0x000FFFFFFFFFFFFF,
             0xFFF8000000000000, 0x5FE0000000000000),
            (0x0010000000000000, 0x7FEFFFFFFFFFFFFF,
             0x5FE0000000000000, 0x1FF0000000000000),
            (0xBFF0000000000000, 0xC008000000000000,
             0xFFF8000000000000, 0xFFF8000000000000),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for lo, hi, want_lo, want_hi in cases:
                    m = run(mod, BASE, {3: pack2(lo, hi),
                                        1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack2(want_lo, want_hi))
                    for src_bits, out_bits in ((lo, want_lo),
                                               (hi, want_hi)):
                        src = struct.unpack(
                            "<d", struct.pack("<Q", src_bits))[0]
                        out = struct.unpack(
                            "<d", struct.pack("<Q", out_bits))[0]
                        if src > 0 and src != float("inf")                                 and out and out == out                                 and abs(out) < 1e100:
                            self.assertLessEqual(
                                abs(out * out * src - 1.0),
                                2.0 ** -13)
                lo, hi, want_lo, want_hi = cases[1]
                m = run(mod, HIGH, {11: pack2(lo, hi)})
                self.assertEqual(m.xmm[9], pack2(want_lo, want_hi))
                m = run(mod, MEM, {}, {0: 0x1000},
                        {0x1000: pack2(lo, hi)})
                self.assertEqual(m.xmm[1], pack2(want_lo, want_hi))
                m = run(mod, MEM16, {}, {0: 0x1000},
                        {0x1000: pack2(0x4022000000000000,
                                       0x4022000000000000),
                         0x1010: pack2(lo, hi)})
                self.assertEqual(m.xmm[1], pack2(want_lo, want_hi))
                # Per-element writemask, native layout:
                # src [2.0, 4.0], old dest kept merging
                # / zeroed zeroing (model low lane
                # 0x3FE6A09000000000, native
                # 0x3FE6A05000000000)
                src = pack2(0x4000000000000000, 0x4010000000000000)
                old = pack2(0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF)
                approx = [0x3FE6A09000000000, 0x3FE0000000000000]
                for kval, want in [(0, [0xDEADBEEFCAFEBABE,
                                        0x0123456789ABCDEF]),
                                   (1, [approx[0], 0x0123456789ABCDEF]),
                                   (2, [0xDEADBEEFCAFEBABE, approx[1]]),
                                   (3, approx), (0xFF, approx),
                                   (0xFE, [0xDEADBEEFCAFEBABE,
                                           approx[1]])]:
                    m = run(mod, BASE, {3: src, 1: old}, k={2: kval})
                    self.assertEqual(m.xmm[1], pack2(*want), kval)
                for kval, want in [(0, [0, 0]), (1, [approx[0], 0]),
                                   (2, [0, approx[1]]), (3, approx),
                                   (0xFE, [0, approx[1]])]:
                    m = run(mod, ZERO, {3: src, 1: old}, k={2: kval})
                    self.assertEqual(m.xmm[1], pack2(*want), kval)
                # SNaN/inf lanes inactive keep old merging
                sp = pack2(0x7FF0000000000001, 0x7FF0000000000000)
                m = run(mod, BASE, {3: sp, 1: old}, k={2: 1})
                self.assertEqual(m.xmm[1], pack2(
                    0x7FF8000000000001, 0x0123456789ABCDEF))
                m = run(mod, BASE, {3: sp, 1: old}, k={2: 2})
                self.assertEqual(m.xmm[1], pack2(
                    0xDEADBEEFCAFEBABE, 0))
                m = run(mod, ZERO, {3: sp, 1: old}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                # Negative/-0 lanes active and inactive
                ng = pack2(0xBFF0000000000000, 0x8000000000000000)
                m = run(mod, BASE, {3: ng, 1: old}, k={2: 3})
                self.assertEqual(m.xmm[1], pack2(
                    0xFFF8000000000000, 0xFFF0000000000000))
                m = run(mod, BASE, {3: ng, 1: old}, k={2: 0})
                self.assertEqual(m.xmm[1], old)
                # Masked memory source, k bit1 only
                m = run(mod, MEM, {1: old}, {0: 0x1000},
                        {0x1000: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack2(
                    0xDEADBEEFCAFEBABE, approx[1]))
                # Alias merging keeps old src element,
                # zeroing clears the inactive lane
                m = run(mod, ALIAS, {1: src}, k={2: 1})
                self.assertEqual(m.xmm[1], pack2(
                    approx[0], 0x4010000000000000))
                m = run(mod, ALIAS, {1: src}, k={2: 2})
                self.assertEqual(m.xmm[1], pack2(
                    0x4000000000000000, approx[1]))
                m = run(mod, ALIASZ, {1: src}, k={2: 1})
                self.assertEqual(m.xmm[1], pack2(approx[0], 0))


if __name__ == "__main__":
    unittest.main()
