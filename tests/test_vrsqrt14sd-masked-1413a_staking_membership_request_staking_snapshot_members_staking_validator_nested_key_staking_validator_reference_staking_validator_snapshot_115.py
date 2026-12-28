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



# masked vrsqrt14sd xmm1{k2}, xmm2, xmm3
def base(z=0):
    return [0x62, 0xF2, 0xED, 0x0A | (z << 7), 0x4F, 0xCB]
HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x4F, 0xCB]  # xmm9{k7}, xmm10, xmm11
ALIAS1 = [0x62, 0xF2, 0xF5, 0x0A, 0x4F, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0x4F, 0xC9]  # xmm1{k2}, xmm2, xmm1
UPPER = 0xFEDCBA9876543210
OLD = 0xDEADBEEFCAFEBABE | (0x9999999999999999 << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vrsqrt14sd", ("x", 1), ("x", 3),
                                  2 | (2 << 4), 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | (2 << 4) | (1 << 7))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x09, 0x4F, 0xCB])
                self.assertEqual(row.cc, 2 | (1 << 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | (7 << 4)))
                for ll in (0x2A, 0x4A, 0xAA, 0xCA):  # LIG
                    row = dec(mod, [0x62, 0xF2, 0xED, ll, 0x4F, 0xCB])
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 3)))
                # unmasked, z without mask, EVEX.b,
                # L'L=11, V'=0 (src1 xmm18), W=0
                # (vrsqrt14ss), pp none/F3/F2, U=0,
                # m-mmmm 00/0F/0F3A, opcode 4E/4D,
                # dest/src2 xmm17/19, memory source,
                # legacy prefix/REX
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x02, 0x4F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x4E, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x4F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x4F, 0x08],
                            [0x62, 0xF2, 0xED, 0x0A, 0x4F, 0x48, 0x01],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x4F, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x4F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Approximate reciprocal square root: only
        # the 2^-14 relative-error bound is
        # architectural, the estimate bits are
        # processor-defined. This model truncates
        # the exact result to 16 mantissa fraction
        # bits; the finite cases below are that
        # model's values (powers of two match
        # native exactly, every case is within
        # 2^-14 of the exact result, checked here),
        # while the special cases match native
        # execution exactly. dest[127:64] always
        # comes from src1, whose low half and
        # src2's high half are ignored.
        cases = [
            (0x3FF0000000000000, 0x3FF0000000000000),
            (0x4000000000000000, 0x3FE6A09000000000),
            (0x4008000000000000, 0x3FE279A000000000),
            (0x4010000000000000, 0x3FE0000000000000),
            (0x3FE0000000000000, 0x3FF6A09000000000),
            (0x3FB999999999999A, 0x40094C5000000000),
            (0x4024000000000000, 0x3FD43D1000000000),
            (0x4059000000000000, 0x3FB9999000000000),
            (0x400921FB54442D18, 0x3FE20DD000000000),
            (0x401C000000000000, 0x3FD8309000000000),
            (0x4022000000000000, 0x3FD5555000000000),
            (0x3FF8000000000000, 0x3FEA20B000000000),
            (0x0010000000000000, 0x5FE0000000000000),
            (0x7FEFFFFFFFFFFFFF, 0x1FF0000000000000),
            (0x000FFFFFFFFFFFFF, 0x5FE0000000000000),
            (0x0000000000000001, 0x6180000000000000),
            (0x3E70000000000000, 0x40B0000000000000),
            (0x40F0000000000000, 0x3F70000000000000),
            (0x0008000000000000, 0x5FE6A09000000000),
            # specials, exact native results
            (0x0000000000000000, 0x7FF0000000000000),
            (0x8000000000000000, 0xFFF0000000000000),
            (0x7FF0000000000000, 0x0000000000000000),
            (0xFFF0000000000000, 0xFFF8000000000000),
            (0x7FF0000000000001, 0x7FF8000000000001),
            (0xFFF4000000000000, 0xFFFC000000000000),
            (0xC008000000000000, 0xFFF8000000000000),
            (0xBFF0000000000000, 0xFFF8000000000000),
            (0x8000000000000001, 0xFFF8000000000000),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src_bits, want in cases:
                    for raw, kval, low in (
                            (base(), 1, want),
                            (base(), 0, 0xDEADBEEFCAFEBABE),
                            (base(z=1), 2, 0)):
                        m = run(mod, raw, {
                            2: 0x0123456789ABCDEF | (UPPER << 64),
                            3: src_bits | (0xDEADBEEFCAFEBABE << 64),
                            1: OLD}, k={2: kval})
                        self.assertEqual(
                            m.xmm[1], low | (UPPER << 64),
                            (hex(src_bits), kval))
                    src = struct.unpack(
                        "<d", struct.pack("<Q", src_bits))[0]
                    out = struct.unpack(
                        "<d", struct.pack("<Q", want))[0]
                    if src > 0 and abs(src) != float("inf")                             and abs(out) != float("inf") and out:
                        exact = 1.0 / (src ** 0.5)
                        self.assertLessEqual(
                            abs(out - exact) / exact, 2.0 ** -14)
                # only writemask bit 0 matters
                for kval, low in ((0, 0xDEADBEEFCAFEBABE),
                                  (2, 0xDEADBEEFCAFEBABE),
                                  (0xFE, 0xDEADBEEFCAFEBABE),
                                  (3, 0x3FF0000000000000),
                                  (0xFF, 0x3FF0000000000000)):
                    m = run(mod, base(), {
                        2: 0x0123456789ABCDEF | (UPPER << 64),
                        3: 0x3FF0000000000000, 1: OLD}, k={2: kval})
                    self.assertEqual(m.xmm[1], low | (UPPER << 64),
                                     kval)
                    m = run(mod, base(z=1), {
                        2: 0x0123456789ABCDEF | (UPPER << 64),
                        3: 0x3FF0000000000000, 1: OLD}, k={2: kval})
                    self.assertEqual(
                        m.xmm[1],
                        (low if kval & 1 else 0) | (UPPER << 64),
                        kval)
                src_bits, want = cases[1]
                # L'L=01 executes as the same form
                m = run(mod, [0x62, 0xF2, 0xED, 0x2A, 0x4F, 0xCB], {
                    2: 0x0123456789ABCDEF | (UPPER << 64),
                    3: src_bits, 1: OLD}, k={2: 1})
                self.assertEqual(m.xmm[1], want | (UPPER << 64))
                m = run(mod, HIGH, {
                    10: 0x0123456789ABCDEF | (UPPER << 64),
                    11: src_bits, 9: OLD}, k={7: 1})
                self.assertEqual(m.xmm[9], want | (UPPER << 64))
                m = run(mod, HIGH, {
                    10: 0x0123456789ABCDEF | (UPPER << 64),
                    11: src_bits, 9: OLD}, k={7: 0})
                self.assertEqual(
                    m.xmm[9],
                    0xDEADBEEFCAFEBABE | (UPPER << 64))
                # dest aliases src1: upper half is the
                # old dest upper half; merging keeps
                # old low, zeroing clears it
                m = run(mod, ALIAS1, {
                    1: 0xAAAAAAAAAAAAAAAA | (UPPER << 64),
                    3: src_bits}, k={2: 1})
                self.assertEqual(m.xmm[1], want | (UPPER << 64))
                m = run(mod, ALIAS1, {
                    1: 0xAAAAAAAAAAAAAAAA | (UPPER << 64),
                    3: src_bits}, k={2: 0})
                self.assertEqual(
                    m.xmm[1],
                    0xAAAAAAAAAAAAAAAA | (UPPER << 64))
                m = run(mod, [0x62, 0xF2, 0xF5, 0x8A, 0x4F, 0xCB], {
                    1: 0xAAAAAAAAAAAAAAAA | (UPPER << 64),
                    3: src_bits}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER << 64)
                # dest aliases src2: low half read
                # before the write, upper from src1;
                # merging keeps old low (= src2 low)
                m = run(mod, ALIAS2, {
                    1: src_bits | (0xBBBBBBBBBBBBBBBB << 64),
                    2: 0x0123456789ABCDEF | (UPPER << 64)},
                    k={2: 1})
                self.assertEqual(m.xmm[1], want | (UPPER << 64))
                m = run(mod, ALIAS2, {
                    1: src_bits | (0xBBBBBBBBBBBBBBBB << 64),
                    2: 0x0123456789ABCDEF | (UPPER << 64)},
                    k={2: 0})
                self.assertEqual(m.xmm[1],
                                 src_bits | (UPPER << 64))
                m = run(mod, [0x62, 0xF2, 0xED, 0x8A, 0x4F, 0xC9], {
                    1: src_bits | (0xBBBBBBBBBBBBBBBB << 64),
                    2: 0x0123456789ABCDEF | (UPPER << 64)},
                    k={2: 0})
                self.assertEqual(m.xmm[1], UPPER << 64)


if __name__ == "__main__":
    unittest.main()
